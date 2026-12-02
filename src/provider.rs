use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::config::DeviceSessionsConfig;
use crate::console::PruneRevokedUserDevices;
use crate::contracts::{
    DefaultDeviceNameResolver, DefaultIpMasker, DefaultOsFamilyDetector, DeviceCookieBuilder,
    DeviceCookieFactory, DeviceNameResolver, DeviceResolver, IpMasker, OsFamilyDetector,
    RememberTokenHasher, Sha256RememberTokenHasher,
};
use crate::error::DeviceSessionsError;
use crate::request::CaptureDeviceRequest;
use crate::resolver::ResolveOrCreateUserDevice;

/// Registers the config, the migrations, the `device-sessions:prune` command, the middleware that
/// keeps each web request's [`DeviceRequest`](crate::DeviceRequest), and the default
/// implementation of every contract.
///
/// ```ignore
/// Application::configure().with_providers(|providers| {
///     providers.add(laravel_device_sessions::DeviceSessionsServiceProvider);
/// });
/// ```
pub struct DeviceSessionsServiceProvider;

impl ServiceProvider for DeviceSessionsServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations()
            .add(laravel::db::migrations!("database/migrations"));
        app.commands().add::<PruneRevokedUserDevices>();
        app.middleware().web(|web| {
            web.append(CaptureDeviceRequest);
        });

        app.singleton_as(async |_| {
            Ok(Arc::new(DefaultDeviceNameResolver) as Arc<dyn DeviceNameResolver>)
        });
        app.singleton_as(async |_| {
            Ok(Arc::new(DefaultOsFamilyDetector) as Arc<dyn OsFamilyDetector>)
        });
        app.singleton_as(async |_| Ok(Arc::new(DefaultIpMasker) as Arc<dyn IpMasker>));
        app.singleton_as(async |_| {
            Ok(Arc::new(DeviceCookieBuilder) as Arc<dyn DeviceCookieFactory>)
        });
        app.singleton_as(async |_| {
            Ok(Arc::new(Sha256RememberTokenHasher) as Arc<dyn RememberTokenHasher>)
        });
        app.singleton_as(async |app| {
            Ok(Arc::new(ResolveOrCreateUserDevice::new(
                app.resolve::<dyn DeviceNameResolver>().await?,
                app.resolve::<dyn OsFamilyDetector>().await?,
                app.resolve::<dyn IpMasker>().await?,
            )) as Arc<dyn DeviceResolver>)
        });
    }

    /// Rejects settings that would break the migrations, the queries or the cookie, before the
    /// first request rather than on it.
    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<DeviceSessionsConfig>();
        for (setting, name) in config.identifiers() {
            let valid = !name.is_empty()
                && name
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '_');
            if !valid {
                return Err(DeviceSessionsError::InvalidConfig {
                    setting,
                    reason: format!(
                        "`{name}` must be a non-empty name of letters, digits and underscores"
                    ),
                }
                .into());
            }
        }

        if config.tables.devices == config.tables.remember_tokens {
            return Err(DeviceSessionsError::InvalidConfig {
                setting: "tables",
                reason: "devices and remember tokens need a table each".to_owned(),
            }
            .into());
        }

        let cookie = &config.cookie.name;
        if cookie.is_empty()
            || !cookie.chars().all(|character| {
                character.is_ascii_graphic() && !"()<>@,;:\\\"/[]?={}".contains(character)
            })
        {
            return Err(DeviceSessionsError::InvalidConfig {
                setting: "cookie.name",
                reason: format!("`{cookie}` isn't a valid cookie name"),
            }
            .into());
        }
        Ok(())
    }
}
