use std::fmt;
use std::marker::PhantomData;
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
use crate::listeners;
use crate::request::CaptureDeviceRequest;
use crate::resolver::ResolveOrCreateUserDevice;
use crate::users::RemembersDevices;

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers the config, the migrations, the `device-sessions:prune` command, the middleware that
/// keeps each browser request's [`DeviceRequest`](crate::DeviceRequest), the default implementation
/// of every contract, and the listeners that keep the devices of `U`, the session guard's user
/// type, in step with the framework's authentication events.
///
/// ```ignore
/// Application::configure().with_providers(|providers| {
///     providers.add(DeviceSessionsServiceProvider::<User>::new());
/// });
/// ```
pub struct DeviceSessionsServiceProvider<U>(PhantomData<fn() -> U>);

impl<U> DeviceSessionsServiceProvider<U> {
    #[must_use]
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U> Default for DeviceSessionsServiceProvider<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> fmt::Debug for DeviceSessionsServiceProvider<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DeviceSessionsServiceProvider<{}>",
            std::any::type_name::<U>()
        )
    }
}

impl<U: RemembersDevices> ServiceProvider for DeviceSessionsServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
        app.commands().add::<PruneRevokedUserDevices>();
        // `stateful_api` lets a single-page app use its session on `api` routes.
        app.middleware()
            .web(|web| {
                web.append(CaptureDeviceRequest);
            })
            .api(|api| {
                api.append(CaptureDeviceRequest);
            });

        let events = app
            .config()
            .section::<DeviceSessionsConfig>()
            .events
            .clone();
        listeners::register::<U>(app.events(), &events);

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
