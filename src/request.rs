use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use laravel::cookie::Cookie;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::session::Session;
use serde::Deserialize;

use crate::contracts::cookie_name;

tokio::task_local! {
    static CURRENT: DeviceRequest;
}

/// The cookie the session guard keeps a remembered login in.
const REMEMBER_COOKIE: &str = "remember_web";

/// The session key the session guard stores the logged-in user under.
const AUTH_SESSION_KEY: &str = "_auth.web";

/// What the package needs to know about the request it runs in: the cookies, the user agent, the
/// client's address and the session, and the cookies it queues for the response.
///
/// The session guard asks the user provider for users without handing it the request, so the
/// [`CaptureDeviceRequest`] middleware keeps the request's `DeviceRequest` for the code that runs
/// inside it, and attaches the cookies queued meanwhile to the response. Outside a request, such
/// as in a test or a queued job, build one with [`DeviceRequest::new`] and run code in it with
/// [`DeviceRequest::scope`].
#[derive(Clone)]
pub struct DeviceRequest(Arc<Inner>);

#[derive(Default)]
struct Inner {
    cookies: Vec<(String, String)>,
    user_agent: Option<String>,
    ip: Option<String>,
    secure: bool,
    session: Option<Session>,
    session_id: Option<String>,
    queued: Mutex<Vec<Cookie>>,
    current_device_id: Mutex<Option<String>>,
    seen_session_id: Mutex<Option<String>>,
}

/// The parts of the remember cookie the provider checks a token against.
#[derive(Debug, Deserialize)]
pub(crate) struct Remembered {
    pub(crate) id: serde_json::Value,
    pub(crate) token: String,
}

impl std::fmt::Debug for DeviceRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceRequest")
            .field("user_agent", &self.0.user_agent)
            .field("ip", &self.0.ip)
            .field("secure", &self.0.secure)
            .finish_non_exhaustive()
    }
}

impl Default for DeviceRequest {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds a [`DeviceRequest`] by hand.
#[derive(Debug, Default)]
#[must_use]
pub struct DeviceRequestBuilder {
    cookies: Vec<(String, String)>,
    user_agent: Option<String>,
    ip: Option<String>,
    secure: bool,
    session_id: Option<String>,
}

impl DeviceRequestBuilder {
    /// A cookie the browser sent.
    pub fn cookie(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.cookies.push((name.into(), value.into()));
        self
    }

    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    pub fn ip(mut self, ip: impl Into<String>) -> Self {
        self.ip = Some(ip.into());
        self
    }

    /// Whether the request came over HTTPS.
    pub const fn secure(mut self, secure: bool) -> Self {
        self.secure = secure;
        self
    }

    /// The session's ID, which keys the device cached between a login and a two-factor challenge.
    pub fn session_id(mut self, id: impl Into<String>) -> Self {
        self.session_id = Some(id.into());
        self
    }

    #[must_use]
    pub fn build(self) -> DeviceRequest {
        DeviceRequest(Arc::new(Inner {
            cookies: self.cookies,
            user_agent: self.user_agent,
            ip: self.ip,
            secure: self.secure,
            session_id: self.session_id,
            ..Inner::default()
        }))
    }
}

impl DeviceRequest {
    /// An empty request: no cookies, no user agent, no address, no session.
    #[must_use]
    pub fn new() -> Self {
        Self::builder().build()
    }

    pub fn builder() -> DeviceRequestBuilder {
        DeviceRequestBuilder::default()
    }

    pub(crate) fn from_request(request: &Request) -> Self {
        let cookies = request
            .header(laravel::http::header::COOKIE)
            .map(|header| {
                header
                    .split(';')
                    .filter_map(|pair| pair.split_once('='))
                    .filter_map(|(name, _)| {
                        let name = name.trim();
                        request.cookie(name).map(|value| (name.to_owned(), value))
                    })
                    .collect()
            })
            .unwrap_or_default();

        Self(Arc::new(Inner {
            cookies,
            user_agent: request
                .header(laravel::http::header::USER_AGENT)
                .map(str::to_owned),
            ip: Some(request.ip().to_string()),
            secure: request.is_secure(),
            seen_session_id: Mutex::new(request.extension::<Session>().map(Session::id)),
            session: request.extension::<Session>().cloned(),
            ..Inner::default()
        }))
    }

    /// The `DeviceRequest` of the code running now, if it runs inside one.
    #[must_use]
    pub fn current() -> Option<Self> {
        CURRENT.try_with(Clone::clone).ok()
    }

    /// Run `future` inside this request, so the package finds it with [`DeviceRequest::current`].
    pub fn scope<F: Future>(self, future: F) -> impl Future<Output = F::Output> {
        CURRENT.scope(self, future)
    }

    /// The value of a cookie the browser sent.
    #[must_use]
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.0
            .cookies
            .iter()
            .find(|(sent, _)| sent == name)
            .map(|(_, value)| value.as_str())
    }

    /// The device cookie's value, trimmed, or `None` when it is missing or blank.
    #[must_use]
    pub fn device_cookie(&self) -> Option<String> {
        let config = laravel::config();
        let cookie = &config.section::<crate::DeviceSessionsConfig>().cookie;
        self.cookie(cookie_name(cookie))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    }

    #[must_use]
    pub fn user_agent(&self) -> Option<&str> {
        self.0.user_agent.as_deref()
    }

    #[must_use]
    pub fn ip(&self) -> Option<&str> {
        self.0.ip.as_deref()
    }

    /// Whether the request came over HTTPS.
    #[must_use]
    pub fn is_secure(&self) -> bool {
        self.0.secure
    }

    /// The session's current ID. It follows the session as it is regenerated, such as at login.
    #[must_use]
    pub fn session_id(&self) -> Option<String> {
        self.0
            .session
            .as_ref()
            .map(Session::id)
            .or_else(|| self.0.session_id.clone())
            .map(|id| id.trim().to_owned())
            .filter(|id| !id.is_empty())
    }

    /// Attach `cookie` to the response once the request is handled.
    pub fn queue_cookie(&self, cookie: Cookie) {
        self.0
            .queued
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(cookie);
    }

    /// Take the cookies queued so far.
    #[must_use]
    pub fn take_queued_cookies(&self) -> Vec<Cookie> {
        std::mem::take(&mut *self.0.queued.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The device of this request: the one [`TrackDevice`](crate::TrackDevice) resolved, or
    /// else the one the device cookie names.
    #[must_use]
    pub fn current_device_id(&self) -> Option<String> {
        self.0
            .current_device_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .filter(|id| !id.is_empty())
            .or_else(|| self.device_cookie())
    }

    pub(crate) fn set_current_device_id(&self, id: String) {
        *self
            .0
            .current_device_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(id);
    }

    /// Whether the session kept its ID since the package last looked, which tells a logout from a
    /// login: the guard gives the session a new ID before it stores a login's remember token, but
    /// only after it stores a logout's. A session renewed for another reason counts as a login.
    /// `false` without a session to look at.
    pub(crate) fn session_kept_its_id(&self) -> bool {
        let Some(id) = self.0.session.as_ref().map(Session::id) else {
            return false;
        };
        let mut seen = self
            .0
            .seen_session_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let kept = seen.as_ref() == Some(&id);
        *seen = Some(id);
        kept
    }

    /// The remembered login the browser presents, if any.
    pub(crate) fn remembered(&self) -> Option<Remembered> {
        serde_json::from_str(self.cookie(REMEMBER_COOKIE)?).ok()
    }

    /// Whether the session already holds a logged-in user, as opposed to a login the guard is
    /// about to restore from the remember cookie.
    pub(crate) fn has_authenticated_session(&self) -> bool {
        self.0
            .session
            .as_ref()
            .is_some_and(|session| session.has(AUTH_SESSION_KEY))
    }
}

/// Keeps the request's [`DeviceRequest`] for the code that handles it, and attaches the device
/// cookies queued meanwhile to the response. The service provider appends it to the `web` and `api`
/// groups, after the session has started and inside cookie encryption, so the device cookie is
/// encrypted like every other. A request without a session, such as one with an API token, comes
/// from no browser and passes through.
#[derive(Clone, Copy, Debug, Default)]
pub struct CaptureDeviceRequest;

impl Middleware for CaptureDeviceRequest {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if request.extension::<Session>().is_none() {
            return Ok(next.run(request).await);
        }
        within(request, async |request| Ok(next.run(request).await)).await
    }
}

/// Run `handle` inside the request's [`DeviceRequest`], creating one unless the code already runs
/// inside one, and attach the queued cookies to the response.
pub(crate) async fn within<F>(request: Request, handle: F) -> laravel::Result<Response>
where
    F: AsyncFnOnce(Request) -> laravel::Result<Response>,
{
    if DeviceRequest::current().is_some() {
        return handle(request).await;
    }

    let device = DeviceRequest::from_request(&request);
    let response = device.clone().scope(handle(request)).await?;

    Ok(device
        .take_queued_cookies()
        .into_iter()
        .fold(response, Response::with_cookie))
}
