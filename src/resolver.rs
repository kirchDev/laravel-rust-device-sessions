use std::sync::Arc;

use async_trait::async_trait;
use laravel::cache::{self, Repository};
use laravel::db::Values;
use laravel::time::ToSpan;

use crate::config::{CacheConfig, DeviceSessionsConfig, settings};
use crate::contracts::{DeviceNameResolver, DeviceResolver, IpMasker, OsFamilyDetector};
use crate::key::Key;
use crate::models::UserDevice;
use crate::request::DeviceRequest;

/// The default [`DeviceResolver`].
pub struct ResolveOrCreateUserDevice {
    names: Arc<dyn DeviceNameResolver>,
    os_families: Arc<dyn OsFamilyDetector>,
    ip_masker: Arc<dyn IpMasker>,
}

impl std::fmt::Debug for ResolveOrCreateUserDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolveOrCreateUserDevice")
            .finish_non_exhaustive()
    }
}

impl ResolveOrCreateUserDevice {
    pub fn new(
        names: Arc<dyn DeviceNameResolver>,
        os_families: Arc<dyn OsFamilyDetector>,
        ip_masker: Arc<dyn IpMasker>,
    ) -> Self {
        Self {
            names,
            os_families,
            ip_masker,
        }
    }

    async fn active_web(
        id: &str,
        user: &Key,
        config: &DeviceSessionsConfig,
    ) -> laravel::Result<Option<UserDevice>> {
        let Some(id) = Key::parse(id, config.keys.primary) else {
            return Ok(None);
        };
        UserDevice::find_active_web(&id, user, config).await
    }
}

#[async_trait]
impl DeviceResolver for ResolveOrCreateUserDevice {
    async fn resolve_or_create(
        &self,
        user: &Key,
        request: &DeviceRequest,
    ) -> laravel::Result<UserDevice> {
        let config = settings();
        let user_agent = request.user_agent();
        let bootstrap_key = request
            .session_id()
            .map(|session| cache_key(&config.cache, BOOTSTRAP, &[&user.to_string(), &session]));

        let mut device = match request.device_cookie() {
            Some(id) => Self::active_web(&id, user, &config).await?,
            None => None,
        };

        if device.is_none()
            && let Some(key) = &bootstrap_key
            && let Some(id) = store(&config.cache)?.get::<String>(key).await?
            && !id.trim().is_empty()
        {
            device = Self::active_web(&id, user, &config).await?;
        }

        let device = match device {
            Some(device) => device,
            None => UserDevice::create(user, self.names.resolve(user_agent), &config).await?,
        };

        let os_family = self.os_families.detect(user_agent);
        let ip_address = self.ip_masker.mask(request.ip());
        device
            .update(
                Values::new()
                    .set("os_family", os_family.as_str())
                    .set("user_agent", user_agent.map(str::to_owned))
                    .set("ip_address", ip_address.clone()),
                &config,
            )
            .await?;

        if let Some(key) = &bootstrap_key {
            let ttl = i64::try_from(config.cache.bootstrap_ttl).unwrap_or(i64::MAX);
            store(&config.cache)?
                .put(key, device.id.to_string(), ttl.seconds())
                .await?;
        }

        Ok(UserDevice {
            os_family: Some(os_family),
            user_agent: user_agent.map(str::to_owned),
            ip_address,
            ..device
        })
    }
}

/// The cache entry that bridges a login and a two-factor challenge.
pub(crate) const BOOTSTRAP: &str = "bootstrap";

/// The cache entry that throttles last-seen writes.
pub(crate) const LAST_SEEN: &str = "last_seen";

/// `{prefix}:{key}:{segments}`, leaving out empty parts.
pub(crate) fn cache_key(config: &CacheConfig, key: &str, segments: &[&str]) -> String {
    [config.key_prefix.as_str(), key]
        .into_iter()
        .chain(segments.iter().copied())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(":")
}

/// The configured cache store.
pub(crate) fn store(config: &CacheConfig) -> laravel::Result<Repository> {
    match &config.store {
        Some(name) => cache::store(name),
        None => cache::store(&laravel::config().cache.default),
    }
}
