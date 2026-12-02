//! The operations behind a "where am I signed in" page. The package ships no routes: call these
//! from your own handlers, so the response stays yours.

use laravel::auth::Authenticatable;
use laravel::db::{Value, Values, col};
use laravel::event::Event;
use laravel::time::ToSpan;

use crate::config::settings;
use crate::key::Key;
use crate::models::{DeviceRememberToken, UserDevice, now};
use crate::resolver::{LAST_SEEN, cache_key, store};

/// Fired when a device's last-seen time is actually written, not on throttled touches. Listen to
/// it to stamp a column of your own, such as `users.last_seen_at`, without the package assuming
/// one exists.
#[derive(Clone, Debug, Event)]
pub struct DeviceTouched {
    /// The key of the user who owns the device.
    pub user_id: Key,
    pub device: UserDevice,
}

/// The user's active devices, most recently seen first.
///
/// # Errors
///
/// Fails when the user's id can't key a device, or when the query fails.
pub async fn list_devices<U: Authenticatable>(user: &U) -> laravel::Result<Vec<UserDevice>> {
    let config = settings();
    let user = Key::of_user(user)?;
    UserDevice::query(&config)
        .filter(UserDevice::owned_by(&user, &config))
        .filter(UserDevice::active())
        .order_by(col("last_seen_at").desc())
        .order_by(col("created_at").desc())
        .order_by(col("id").desc())
        .get()
        .await
}

/// Revoke one of the user's active devices and its active remember tokens. `false` when the user
/// owns no active device with that key.
///
/// Revoking ends the browser's remember-me login, not a session it still has open.
///
/// # Errors
///
/// Fails when the user's id can't key a device, or when a query fails.
pub async fn revoke_device<U: Authenticatable>(user: &U, device_id: &str) -> laravel::Result<bool> {
    let config = settings();
    let user = Key::of_user(user)?;
    let Some(id) = Key::parse(device_id, config.keys.primary) else {
        return Ok(false);
    };
    let Some(device) = UserDevice::query(&config)
        .filter(UserDevice::is(&id, &config))
        .filter(UserDevice::owned_by(&user, &config))
        .filter(UserDevice::active())
        .first::<UserDevice>()
        .await?
    else {
        return Ok(false);
    };

    let now = now();
    device
        .update(Values::new().set("revoked_at", now), &config)
        .await?;
    DeviceRememberToken::revoke_for(&[device.id], now, &config).await?;
    Ok(true)
}

/// Revoke every active device of the user except `current_device_id`, and their active remember
/// tokens. Does nothing without a current device, so a request that can't tell which device it
/// comes from never signs the user out everywhere.
///
/// # Errors
///
/// Fails when the user's id can't key a device, or when a query fails.
pub async fn revoke_other_devices<U: Authenticatable>(
    user: &U,
    current_device_id: Option<&str>,
) -> laravel::Result<()> {
    revoke_other_devices_of(&Key::of_user(user)?, current_device_id).await
}

pub(crate) async fn revoke_other_devices_of(
    user: &Key,
    current_device_id: Option<&str>,
) -> laravel::Result<()> {
    let Some(current) = current_device_id.map(str::trim).filter(|id| !id.is_empty()) else {
        return Ok(());
    };
    let config = settings();

    let mut others = UserDevice::table(&config)
        .filter(UserDevice::owned_by(user, &config))
        .filter(UserDevice::active());
    if let Some(current) = Key::parse(current, config.keys.primary) {
        others = others.filter(col("id").ne(current.bind(config.keys.primary)));
    }
    let ids: Vec<Key> = others.pluck("id").await?;
    if ids.is_empty() {
        return Ok(());
    }

    let now = now();
    let bound: Vec<Value<'static>> = ids.iter().map(|id| id.bind(config.keys.primary)).collect();
    UserDevice::table(&config)
        .filter(col("id").is_in(bound))
        .update(Values::new().set("revoked_at", now).set("updated_at", now))
        .await?;
    DeviceRememberToken::revoke_for(&ids, now, &config).await
}

/// Rename one of the user's active devices. The name is trimmed. `None` when the user owns no
/// active device with that key.
///
/// # Errors
///
/// Fails when the user's id can't key a device, or when a query fails.
pub async fn rename_device<U: Authenticatable>(
    user: &U,
    device_id: &str,
    name: &str,
) -> laravel::Result<Option<UserDevice>> {
    let config = settings();
    let user = Key::of_user(user)?;
    let Some(id) = Key::parse(device_id, config.keys.primary) else {
        return Ok(None);
    };
    let Some(device) = UserDevice::query(&config)
        .filter(UserDevice::is(&id, &config))
        .filter(UserDevice::owned_by(&user, &config))
        .filter(UserDevice::active())
        .first::<UserDevice>()
        .await?
    else {
        return Ok(None);
    };

    device
        .update(Values::new().set("name", name.trim().to_owned()), &config)
        .await?;
    UserDevice::find(&device.id).await
}

/// Stamp the device as seen and used now, at most once per `cache.last_seen_throttle` seconds,
/// and fire [`DeviceTouched`] when it does.
///
/// # Errors
///
/// Fails when the user's id can't key a device, or when the cache, the query or a listener fails.
pub async fn touch_device_last_seen<U: Authenticatable>(
    user: &U,
    device: &UserDevice,
) -> laravel::Result<()> {
    touch(&Key::of_user(user)?, device).await
}

pub(crate) async fn touch(user: &Key, device: &UserDevice) -> laravel::Result<()> {
    let config = settings();
    let key = cache_key(
        &config.cache,
        LAST_SEEN,
        &[&user.to_string(), &device.id.to_string()],
    );
    let cache = store(&config.cache)?;
    if cache.has(&key).await? {
        return Ok(());
    }

    let now = now();
    device
        .update(
            Values::new()
                .set("last_seen_at", now)
                .set("last_used_at", now),
            &config,
        )
        .await?;

    DeviceTouched {
        user_id: user.clone(),
        device: UserDevice {
            last_seen_at: Some(now),
            last_used_at: Some(now),
            ..device.clone()
        },
    }
    .dispatch()
    .await?;

    let throttle = i64::try_from(config.cache.last_seen_throttle).unwrap_or(i64::MAX);
    cache.put(&key, true, throttle.seconds()).await
}
