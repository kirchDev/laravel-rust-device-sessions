use std::future::Future;

use laravel::auth::Authenticatable;
use laravel::db::col;

use crate::config::settings;
use crate::key::Key;
use crate::models::UserDevice;
use crate::request::DeviceRequest;

/// Devices for any user type. Every `Authenticatable` gets it through a blanket implementation:
/// `use laravel_device_sessions::HasDeviceSessions;`, then `user.devices()`.
pub trait HasDeviceSessions: Authenticatable {
    /// Every device of the user, revoked ones included, oldest first.
    fn devices(&self) -> impl Future<Output = laravel::Result<Vec<UserDevice>>> + Send {
        let user = Key::of_user(self);
        async move {
            let config = settings();
            UserDevice::query(&config)
                .filter(UserDevice::owned_by(&user?, &config))
                .order_by(col("id").asc())
                .get()
                .await
        }
    }

    /// The current request's device: the one `TrackDevice` resolved, or else the one the device
    /// cookie names. `None` outside a request.
    fn current_device_id(&self) -> Option<String> {
        DeviceRequest::current().and_then(|request| request.current_device_id())
    }

    /// The current device, while it is active and belongs to the user.
    fn current_device(&self) -> impl Future<Output = laravel::Result<Option<UserDevice>>> + Send {
        let user = Key::of_user(self);
        let current = self.current_device_id();
        async move {
            let config = settings();
            let Some(id) = current.and_then(|id| Key::parse(&id, config.keys.primary)) else {
                return Ok(None);
            };
            UserDevice::query(&config)
                .filter(UserDevice::is(&id, &config))
                .filter(UserDevice::owned_by(&user?, &config))
                .filter(UserDevice::active())
                .first()
                .await
        }
    }
}

impl<U: Authenticatable> HasDeviceSessions for U {}
