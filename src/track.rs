use std::fmt;
use std::marker::PhantomData;

use laravel::auth::{Auth, Authenticatable};
use laravel::http::{Middleware, Next, Request, Response};
use laravel::session::Session;

use crate::actions::touch;
use crate::contracts::{DeviceCookieFactory, DeviceResolver};
use crate::key::Key;
use crate::request::{DeviceRequest, within};

/// Resolves and freshens the logged-in user's device on every request, touches its last-seen
/// time (throttled), makes it the request's current device, and queues the device cookie when the
/// browser lacks the right one. Guests pass through untouched, and so do requests without a
/// session, such as those with an API token: they come from no browser, and would get a new device
/// each.
///
/// Attach it to your authenticated routes, after `Authenticate`:
///
/// ```ignore
/// route
///     .middleware((Authenticate, TrackDevice::<User>::new()))
///     .group(|route| { /* … */ });
/// ```
pub struct TrackDevice<U>(PhantomData<fn() -> U>);

impl<U> TrackDevice<U> {
    #[must_use]
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U> Default for TrackDevice<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> Clone for TrackDevice<U> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<U> Copy for TrackDevice<U> {}

impl<U> fmt::Debug for TrackDevice<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TrackDevice<{}>", std::any::type_name::<U>())
    }
}

impl<U: Authenticatable> Middleware for TrackDevice<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if request.extension::<Session>().is_none() {
            return Ok(next.run(request).await);
        }
        // Loading the user may restore a remembered login, which needs the device request, so
        // everything runs inside it.
        within(request, async move |mut request| {
            let auth = match laravel::http::__extract::<Auth<U>>(&mut request).await {
                Ok(auth) => auth,
                Err(rejection) => return Ok(*rejection),
            };
            if let Some(user) = auth.user().await?
                && let Some(device_request) = DeviceRequest::current()
            {
                track(&Key::of_user(&user)?, &device_request).await?;
            }
            Ok(next.run(request).await)
        })
        .await
    }
}

async fn track(user: &Key, request: &DeviceRequest) -> laravel::Result<()> {
    let cookie = request.device_cookie();
    let device = laravel::resolve::<dyn DeviceResolver>()
        .await?
        .resolve_or_create(user, request)
        .await?;
    touch(user, &device).await?;

    let device_id = device.id.to_string();
    if cookie.as_deref() != Some(device_id.as_str()) {
        let cookie = laravel::resolve::<dyn DeviceCookieFactory>()
            .await?
            .make(request, &device_id);
        request.queue_cookie(cookie);
    }
    request.set_current_device_id(device_id);
    Ok(())
}

/// Resolve `user`'s device for the current request and queue its cookie, for a step that knows
/// the user before the login completes, such as a two-factor step of your own. The challenge
/// Laravel issues binds the device by itself. A remember-me login that
/// completes afterwards finds the same device through the cookie, or through the bootstrap cache
/// while the cookie hasn't come back yet. `None` outside a request.
///
/// # Errors
///
/// Fails when the user's id can't key a device, or when resolving the device fails.
pub async fn bind_device<A: Authenticatable>(
    user: &A,
) -> laravel::Result<Option<crate::UserDevice>> {
    let Some(request) = DeviceRequest::current() else {
        return Ok(None);
    };
    let device = laravel::resolve::<dyn DeviceResolver>()
        .await?
        .resolve_or_create(&Key::of_user(user)?, &request)
        .await?;
    let cookie = laravel::resolve::<dyn DeviceCookieFactory>()
        .await?
        .make(&request, &device.id.to_string());
    request.queue_cookie(cookie);
    Ok(Some(device))
}
