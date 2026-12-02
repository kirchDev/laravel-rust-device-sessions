use std::fmt;
use std::sync::Arc;

use laravel::auth::__private::DerivedAuthenticatable;
use laravel::auth::{Authenticatable, UserProvider};
use laravel::container::Container;
use laravel::db::{Values, col};
use laravel::hash::PasswordHash;
use laravel::time::ToSpan;

use crate::actions::revoke_other_devices_of;
use crate::config::{DeviceSessionsConfig, settings};
use crate::contracts::{DeviceCookieFactory, DeviceResolver, RememberTokenHasher};
use crate::key::Key;
use crate::models::{DeviceRememberToken, UserDevice, now};
use crate::request::DeviceRequest;

/// A user provider whose remember tokens are bound to a device row and the device cookie, instead
/// of the users table's single `remember_token` column. It wraps the provider that finds the
/// users, such as `model::Users<User>`:
///
/// ```ignore
/// Application::configure().with_auth(|auth, _| {
///     auth.session::<DeviceAwareUsers<model::Users<User>>>();
/// });
/// ```
///
/// - A login with "remember me" binds a fresh token to the browser's device row, revokes the
///   device's previous token, and queues the device cookie when the browser lacks the right one.
/// - A remember cookie logs the user back in only together with the device cookie of the row its
///   token belongs to, while that row and token are active and unexpired.
/// - Logging out rotates the token of the current device only, so the user's other remembered
///   browsers stay signed in.
///
/// The user type derives `Authenticatable`: the provider sets the remember token the session
/// guard compares, which only a derived implementation can store.
pub struct DeviceAwareUsers<P> {
    inner: Arc<P>,
}

impl<P> fmt::Debug for DeviceAwareUsers<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceAwareUsers<{}>", std::any::type_name::<P>())
    }
}

impl<P> DeviceAwareUsers<P> {
    /// Wrap `inner`, which finds and stores the users.
    pub fn new(inner: Arc<P>) -> Self {
        Self { inner }
    }

    /// The wrapped provider.
    #[must_use]
    pub fn inner(&self) -> &P {
        &self.inner
    }
}

impl<P> UserProvider for DeviceAwareUsers<P>
where
    P: UserProvider,
    P::User: DerivedAuthenticatable,
{
    type User = P::User;

    async fn find(
        &self,
        id: &<Self::User as Authenticatable>::Id,
    ) -> laravel::Result<Option<Self::User>> {
        let Some(user) = self.inner.find(id).await? else {
            return Ok(None);
        };
        let mut user = self.without_column_token(user).await?;

        if let Some(token) = remembered_token(&user).await? {
            user.set_remember_token(token);
        }
        Ok(Some(user))
    }

    async fn find_for_login(&self, login: &str) -> laravel::Result<Option<Self::User>> {
        match self.inner.find_for_login(login).await? {
            Some(user) => Ok(Some(self.without_column_token(user).await?)),
            None => Ok(None),
        }
    }

    async fn update_password(
        &self,
        user: &Self::User,
        password: &PasswordHash,
    ) -> laravel::Result<()> {
        self.inner.update_password(user, password).await?;

        // `Auth::update_password` signs the user out of every other session, while a password
        // rehashed at login happens before the session holds the user. Only the former revokes.
        let Some(request) = DeviceRequest::current() else {
            return Ok(());
        };
        if request.has_authenticated_session() && settings().events.revokes_other_devices() {
            revoke_other_devices_of(&Key::of_user(user)?, request.current_device_id().as_deref())
                .await?;
        }
        Ok(())
    }

    async fn update_remember_token(&self, user: &Self::User, token: &str) -> laravel::Result<()> {
        if token.trim().is_empty() {
            return Ok(());
        }
        let Some(request) = DeviceRequest::current() else {
            return Ok(());
        };
        let config = settings();
        let user = Key::of_user(user)?;

        let device = laravel::resolve::<dyn DeviceResolver>()
            .await?
            .resolve_or_create(&user, &request)
            .await?;
        let device_id = device.id.to_string();
        if request.device_cookie().as_deref() != Some(device_id.as_str()) {
            let cookie = laravel::resolve::<dyn DeviceCookieFactory>()
                .await?
                .make(&request, &device_id);
            request.queue_cookie(cookie);
        }
        request.set_current_device_id(device_id);

        DeviceRememberToken::revoke_for(std::slice::from_ref(&device.id), now(), &config).await?;
        let hash = laravel::resolve::<dyn RememberTokenHasher>()
            .await?
            .hash(token);
        DeviceRememberToken::create(&device.id, hash, token_expiry(&config), &config).await?;
        Ok(())
    }

    async fn mark_email_as_verified(&self, user: &Self::User) -> laravel::Result<()> {
        self.inner.mark_email_as_verified(user).await
    }

    fn __id_column() -> &'static str {
        P::__id_column()
    }

    async fn __resolve(container: Container) -> laravel::Result<Arc<Self>>
    where
        Self: Sized,
    {
        Ok(Arc::new(Self::new(P::__resolve(container).await?)))
    }
}

impl<P> DeviceAwareUsers<P>
where
    P: UserProvider,
    P::User: DerivedAuthenticatable,
{
    /// The users table's own `remember_token` is dead under this provider, but the session guard
    /// reuses a token the user already carries instead of issuing one, so a value left from before
    /// the switch would keep any token from being bound to a device. Clear it, in the row and on
    /// the loaded user.
    async fn without_column_token(&self, mut user: P::User) -> laravel::Result<P::User> {
        if user.remember_token().is_some_and(|token| !token.is_empty()) {
            self.inner.update_remember_token(&user, "").await?;
        }
        user.set_remember_token(String::new());
        Ok(user)
    }
}

/// The token of the remember cookie, when it belongs to `user` and matches an active, unexpired
/// token of the device the device cookie names. The session guard compares the user's token with
/// the cookie's, so handing it over is what lets the login through.
async fn remembered_token<U: Authenticatable>(user: &U) -> laravel::Result<Option<String>> {
    let Some(request) = DeviceRequest::current() else {
        return Ok(None);
    };
    let Some(remembered) = request.remembered() else {
        return Ok(None);
    };
    let token = remembered.token.trim();
    if token.is_empty() || remembered.id != serde_json::to_value(user.auth_id())? {
        return Ok(None);
    }
    let config = settings();
    let Some(device_id) = request
        .device_cookie()
        .and_then(|id| Key::parse(&id, config.keys.primary))
    else {
        return Ok(None);
    };

    let user = Key::of_user(user)?;
    let Some(device) = UserDevice::find_active_web(&device_id, &user, &config).await? else {
        return Ok(None);
    };
    let hash = laravel::resolve::<dyn RememberTokenHasher>()
        .await?
        .hash(token);
    let now = now();
    let Some(remember_token) = DeviceRememberToken::of_device(&device.id, &config)
        .select([
            "id",
            "user_device_id",
            "token_hash",
            "expires_at",
            "last_used_at",
            "revoked_at",
            "created_at",
            "updated_at",
        ])
        .filter(col("token_hash").eq(hash))
        .filter(col("revoked_at").is_null())
        .filter(col("expires_at").is_null() | col("expires_at").gt(now))
        .first::<DeviceRememberToken>()
        .await?
    else {
        return Ok(None);
    };

    // On every request of a remembered browser the session already holds the user, and the
    // token only has to match; the login it restores is what counts as using the device.
    if !request.has_authenticated_session() {
        stamp_used(&remember_token, &device, &config).await?;
    }
    Ok(Some(remembered.token))
}

async fn stamp_used(
    token: &DeviceRememberToken,
    device: &UserDevice,
    config: &DeviceSessionsConfig,
) -> laravel::Result<()> {
    let now = now();
    laravel::db::table(config.tables.remember_tokens.as_str())
        .filter(col("id").eq(token.id.bind(config.keys.primary)))
        .update(
            Values::new()
                .set("last_used_at", now)
                .set("updated_at", now),
        )
        .await?;
    device
        .update(Values::new().set("last_used_at", now), config)
        .await
}

fn token_expiry(config: &DeviceSessionsConfig) -> Option<laravel::time::Timestamp> {
    let minutes = i64::try_from(config.remember.lifetime?).unwrap_or(i64::MAX);
    laravel::now()
        .checked_add(minutes.minutes())
        .ok()
        .map(|at| at.timestamp())
}
