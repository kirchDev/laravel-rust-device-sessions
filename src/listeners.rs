//! Reactions to the framework's authentication events, which
//! [`DeviceSessionsServiceProvider`](crate::DeviceSessionsServiceProvider) registers for the
//! application's user type.

use laravel::auth::Authenticatable;
use laravel::auth::events::{
    CurrentDeviceLoggedOut, LoggedIn, LoggedOut, OtherDevicesLoggedOut, TwoFactorChallenged,
    TwoFactorDisabled, TwoFactorEnabled,
};
use laravel::event::{Dispatcher, Event};

use crate::actions::revoke_other_devices;
use crate::config::{EventsConfig, settings};
use crate::key::Key;
use crate::models::{DeviceRememberToken, UserDevice, now};
use crate::request::DeviceRequest;
use crate::track::bind_device;
use crate::users::{bind_token, bound_token};

pub(crate) fn register<U: Authenticatable>(events: &mut Dispatcher, config: &EventsConfig) {
    events
        .listen(bind_reused_token::<U>)
        .listen(bind_challenged_device::<U>)
        .listen(|event: Event<LoggedOut<U>>| async move { revoke_current_token(&event.user).await })
        .listen(|event: Event<CurrentDeviceLoggedOut<U>>| async move {
            revoke_current_token(&event.user).await
        });

    if config.revokes_other_devices() {
        events
            .listen(|event: Event<OtherDevicesLoggedOut<U>>| async move {
                revoke_others(&event.user).await
            })
            // Both change what sessions are checked against, which signs the other devices out.
            .listen(
                |event: Event<TwoFactorEnabled<U>>| async move { revoke_others(&event.user).await },
            )
            .listen(|event: Event<TwoFactorDisabled<U>>| async move {
                revoke_others(&event.user).await
            });
    }
}

/// The guard remembers a user who already carries a token with that token, and never asks the
/// provider to store one. Bind it here, or the remember cookie would belong to no device.
async fn bind_reused_token<U: Authenticatable>(event: Event<LoggedIn<U>>) -> laravel::Result<()> {
    if !event.remember {
        return Ok(());
    }
    let Some(token) = event
        .user
        .remember_token()
        .filter(|token| !token.is_empty())
    else {
        return Ok(());
    };
    let Some(request) = DeviceRequest::current() else {
        return Ok(());
    };
    let user = Key::of_user(&event.user)?;
    if bound_token(&user, token, &request).await?.is_none() {
        bind_token(&user, token, &request).await?;
    }
    Ok(())
}

/// A challenged user is known a request before the login completes, so the browser can carry its
/// device cookie by then.
async fn bind_challenged_device<U: Authenticatable>(
    event: Event<TwoFactorChallenged<U>>,
) -> laravel::Result<()> {
    bind_device(&event.user).await?;
    Ok(())
}

/// End the remembered login of the device that logs out. `Auth::logout` has already replaced its
/// token with one no browser holds, which would otherwise stay active. `Auth::logout_current_device`
/// keeps the user's token, because a token the user's browsers share must survive it, but a
/// device's token is its own.
async fn revoke_current_token<U: Authenticatable>(user: &U) -> laravel::Result<()> {
    let config = settings();
    let Some(id) = DeviceRequest::current()
        .and_then(|request| request.current_device_id())
        .and_then(|id| Key::parse(&id, config.keys.primary))
    else {
        return Ok(());
    };
    let user = Key::of_user(user)?;
    if let Some(device) = UserDevice::find_active_web(&id, &user, &config).await? {
        DeviceRememberToken::revoke_for(&[device.id], now(), &config).await?;
    }
    Ok(())
}

async fn revoke_others<U: Authenticatable>(user: &U) -> laravel::Result<()> {
    let current = DeviceRequest::current().and_then(|request| request.current_device_id());
    revoke_other_devices(user, current.as_deref()).await
}
