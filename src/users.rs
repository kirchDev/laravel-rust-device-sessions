use std::fmt;
use std::sync::Arc;

use laravel::auth::{Authenticatable, RememberToken, TwoFactorUpdate, UserProvider};
use laravel::container::Container;
use laravel::db::{Values, col};
use laravel::hash::PasswordHash;
use laravel::time::ToSpan;

use crate::config::{DeviceSessionsConfig, settings};
use crate::contracts::{DeviceCookieFactory, DeviceResolver, RememberTokenHasher};
use crate::key::Key;
use crate::models::{DeviceRememberToken, UserDevice, now};
use crate::request::DeviceRequest;

/// The length of the remember tokens the session guard generates.
const TOKEN_LENGTH: usize = 60;

/// The length of the generation a remember token starts with once the user has turned two-factor
/// authentication off.
const GENERATION_LENGTH: usize = 20;

/// A user whose remember token the package can set on the loaded value. The session guard compares
/// that token with the one in the remember cookie, so [`DeviceAwareUsers`] sets it to the token of
/// the browser's device instead of the users table's column:
///
/// ```ignore
/// impl RemembersDevices for User {
///     fn set_remember_token(&mut self, token: Option<RememberToken>) {
///         self.remember_token = token;
///     }
/// }
/// ```
pub trait RemembersDevices: Authenticatable {
    /// Set the token [`Authenticatable::remember_token`] returns. Change only this value; don't
    /// store it.
    fn set_remember_token(&mut self, token: Option<RememberToken>);
}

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
/// - Logging out revokes the token of the current device only, so the user's other remembered
///   browsers stay signed in.
///
/// Register [`DeviceSessionsServiceProvider`](crate::DeviceSessionsServiceProvider) for the same
/// user type: its listeners complete what the provider can't see, such as a login that reuses a
/// token the user already carries.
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
    P::User: RemembersDevices,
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
            user.set_remember_token(Some(token.into()));
        }
        Ok(Some(user))
    }

    async fn find_for_login(&self, login: &str) -> laravel::Result<Option<Self::User>> {
        match self.inner.find_for_login(login).await? {
            Some(user) => Ok(Some(self.without_column_token(user).await?)),
            None => Ok(None),
        }
    }

    async fn find_by_email(&self, email: &str) -> laravel::Result<Option<Self::User>> {
        match self.inner.find_by_email(email).await? {
            Some(user) => Ok(Some(self.without_column_token(user).await?)),
            None => Ok(None),
        }
    }

    async fn update_password(
        &self,
        user: &Self::User,
        password: &PasswordHash,
    ) -> laravel::Result<()> {
        self.inner.update_password(user, password).await
    }

    async fn update_remember_token(&self, user: &Self::User, token: &str) -> laravel::Result<()> {
        if token.trim().is_empty() {
            return Ok(());
        }
        let Some(request) = DeviceRequest::current() else {
            return Ok(());
        };
        let user = Key::of_user(user)?;
        if request.session_kept_its_id() {
            // A logout: the token is a random one no browser gets. Binding it would create a
            // device for a browser that has none.
            return revoke_current_token(&user, &request).await;
        }
        bind_token(&user, token, &request).await
    }

    async fn update_two_factor(
        &self,
        user: &Self::User,
        update: TwoFactorUpdate<'_>,
    ) -> laravel::Result<Option<Self::User>> {
        let Some(mut updated) = self.inner.update_two_factor(user, update).await? else {
            return Ok(None);
        };
        let generation = match update {
            TwoFactorUpdate::Disable(_) => updated.remember_token().and_then(generation_of),
            TwoFactorUpdate::Store(_) => None,
        };

        // The guard puts the updated user's token in the browser's new remember cookie.
        let token = match generation {
            // Turning two-factor off starts a new generation, which the device's token must carry.
            Some(generation) => {
                let token = token_of_generation(generation);
                if let Some(request) = DeviceRequest::current()
                    && let Some(remembered) = request.remembered()
                    && user.remember_token() == Some(&remembered.token)
                {
                    bind_token(&Key::of_user(user)?, &token, &request).await?;
                }
                Some(token)
            }
            None => user.remember_token().map(str::to_owned),
        };
        updated.set_remember_token(token.map(Into::into));
        Ok(Some(updated))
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
    P::User: RemembersDevices,
{
    /// The users table's own `remember_token` holds no login under this provider, but the session
    /// guard reuses a token the user already carries instead of issuing one, so a value left from
    /// before the switch would keep any token from being bound to a device. Clear it, in the row
    /// and on the loaded user.
    ///
    /// The exception is the generation the column holds after the user turned two-factor
    /// authentication off. It is part of the fingerprint every session is checked against, and
    /// losing it would bring sessions from before two-factor authentication back to life. The row
    /// keeps it, and the user carries a random token of that generation, which no cookie matches.
    async fn without_column_token(&self, mut user: P::User) -> laravel::Result<P::User> {
        let token = match current_generation(&user) {
            Some(generation) => Some(token_of_generation(generation)),
            None => {
                if user.remember_token().is_some_and(|token| !token.is_empty()) {
                    self.inner.update_remember_token(&user, "").await?;
                }
                None
            }
        };
        user.set_remember_token(token.map(Into::into));
        Ok(user)
    }
}

/// The generation at the start of `token`, if it has one.
fn generation_of(token: &str) -> Option<&str> {
    let (generation, _) = token.split_once(':')?;
    (generation.len() == GENERATION_LENGTH).then_some(generation)
}

/// The generation the guard reads from the user's token. While two-factor authentication is on,
/// the guard identifies the user by its secret instead.
fn current_generation<U: Authenticatable>(user: &U) -> Option<&str> {
    if user.two_factor().is_some() {
        return None;
    }
    user.remember_token().and_then(generation_of)
}

/// A new random token of `generation`, in the form the guard gives its own.
fn token_of_generation(generation: &str) -> String {
    let random = laravel::str::random(TOKEN_LENGTH - GENERATION_LENGTH - 1);
    format!("{generation}:{random}")
}

/// Bind `token` to the device `request` comes from: it replaces the device's previous token, and
/// the device cookie is queued when the browser lacks the right one.
pub(crate) async fn bind_token(
    user: &Key,
    token: &str,
    request: &DeviceRequest,
) -> laravel::Result<()> {
    let config = settings();
    let device = laravel::resolve::<dyn DeviceResolver>()
        .await?
        .resolve_or_create(user, request)
        .await?;
    let device_id = device.id.to_string();
    if request.device_cookie().as_deref() != Some(device_id.as_str()) {
        let cookie = laravel::resolve::<dyn DeviceCookieFactory>()
            .await?
            .make(request, &device_id);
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

/// Revoke the tokens of the device `request` comes from, if it has one.
pub(crate) async fn revoke_current_token(
    user: &Key,
    request: &DeviceRequest,
) -> laravel::Result<()> {
    let config = settings();
    let Some(id) = request
        .current_device_id()
        .and_then(|id| Key::parse(&id, config.keys.primary))
    else {
        return Ok(());
    };
    if let Some(device) = UserDevice::find_active_web(&id, user, &config).await? {
        DeviceRememberToken::revoke_for(&[device.id], now(), &config).await?;
    }
    Ok(())
}

/// The device the device cookie names and its row for `token`, when both are `user`'s, active and
/// unexpired.
pub(crate) async fn bound_token(
    user: &Key,
    token: &str,
    request: &DeviceRequest,
) -> laravel::Result<Option<(UserDevice, DeviceRememberToken)>> {
    let config = settings();
    let Some(device_id) = request
        .device_cookie()
        .and_then(|id| Key::parse(&id, config.keys.primary))
    else {
        return Ok(None);
    };
    let Some(device) = UserDevice::find_active_web(&device_id, user, &config).await? else {
        return Ok(None);
    };
    let hash = laravel::resolve::<dyn RememberTokenHasher>()
        .await?
        .hash(token);
    let token = DeviceRememberToken::of_device(&device.id, &config)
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
        .filter(col("expires_at").is_null() | col("expires_at").gt(now()))
        .first::<DeviceRememberToken>()
        .await?;
    Ok(token.map(|token| (device, token)))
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
    if remembered.token.trim().is_empty()
        || remembered.id != serde_json::to_value(user.auth_id())?
        // A token of another generation would replace the user's, and with it the fingerprint.
        || (user.two_factor().is_none()
            && generation_of(&remembered.token) != current_generation(user))
    {
        return Ok(None);
    }
    let Some((device, token)) =
        bound_token(&Key::of_user(user)?, &remembered.token, &request).await?
    else {
        return Ok(None);
    };

    // On every request of a remembered browser the session already holds the user, and the
    // token only has to match; the login it restores is what counts as using the device.
    if !request.has_authenticated_session() {
        stamp_used(&token, &device, &settings()).await?;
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
