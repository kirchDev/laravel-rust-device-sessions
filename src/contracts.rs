//! The behaviour an application may replace. Each contract is registered in the container with a
//! default implementation; register your own under the same `dyn` type in `with_services` to
//! replace it:
//!
//! ```ignore
//! app.singleton_as(async |_| Ok(Arc::new(StrictMasker) as Arc<dyn laravel_device_sessions::IpMasker>));
//! ```

use std::net::IpAddr;

use async_trait::async_trait;
use laravel::cookie::Cookie;
use laravel::time::ToSpan;
use sha2::{Digest, Sha256};

use crate::config::CookieConfig;
use crate::key::Key;
use crate::models::{DeviceOsFamily, UserDevice};
use crate::request::DeviceRequest;

/// Resolves the device a request comes from: by the device cookie, then by the device cached for
/// the user and session, and creates one when neither finds an active row of the user. Either
/// way it refreshes the row's user agent, OS family and masked IP address.
#[async_trait]
pub trait DeviceResolver: Send + Sync {
    async fn resolve_or_create(
        &self,
        user: &Key,
        request: &DeviceRequest,
    ) -> laravel::Result<UserDevice>;
}

/// Builds a readable default name for a device from its User-Agent, such as "Chrome on Windows".
pub trait DeviceNameResolver: Send + Sync {
    fn resolve(&self, user_agent: Option<&str>) -> String;
}

/// Classifies the operating system family from a User-Agent.
pub trait OsFamilyDetector: Send + Sync {
    fn detect(&self, user_agent: Option<&str>) -> DeviceOsFamily;
}

/// Reduces an IP address before it is stored, or returns `None` when it can't be parsed.
/// Returning the input unchanged turns masking off.
pub trait IpMasker: Send + Sync {
    fn mask(&self, ip_address: Option<&str>) -> Option<String>;
}

/// Builds the long-lived cookie that binds a browser to its device row.
pub trait DeviceCookieFactory: Send + Sync {
    fn make(&self, request: &DeviceRequest, device_id: &str) -> Cookie;
}

/// Hashes a remember token for storage and lookup. It must be deterministic, so a token the
/// browser presents can be matched against the stored hash.
pub trait RememberTokenHasher: Send + Sync {
    fn hash(&self, token: &str) -> String;
}

/// "Chrome on Windows", from the first browser and platform the User-Agent names.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultDeviceNameResolver;

impl DeviceNameResolver for DefaultDeviceNameResolver {
    fn resolve(&self, user_agent: Option<&str>) -> String {
        let Some(agent) = user_agent.filter(|agent| !agent.trim().is_empty()) else {
            return "Unknown device".to_owned();
        };
        let agent = agent.to_lowercase();

        // Edge names Chrome and Safari, and Chrome names Safari, so the order matters.
        let browser = [
            ("edg/", "Edge"),
            ("chrome/", "Chrome"),
            ("firefox/", "Firefox"),
            ("safari/", "Safari"),
        ]
        .into_iter()
        .find(|(needle, _)| agent.contains(needle))
        .map_or("Browser", |(_, browser)| browser);

        // iOS before macOS: an iPhone's user agent also says "like Mac OS X".
        let platform = if agent.contains("windows") {
            "Windows"
        } else if agent.contains("android") {
            "Android"
        } else if agent.contains("iphone") || agent.contains("ipad") || agent.contains("ios") {
            "iOS"
        } else if agent.contains("mac os") || agent.contains("macintosh") {
            "macOS"
        } else if agent.contains("linux") {
            "Linux"
        } else {
            "Unknown OS"
        };

        format!("{browser} on {platform}")
    }
}

/// Classifies with [`DeviceOsFamily::from_user_agent`].
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultOsFamilyDetector;

impl OsFamilyDetector for DefaultOsFamilyDetector {
    fn detect(&self, user_agent: Option<&str>) -> DeviceOsFamily {
        DeviceOsFamily::from_user_agent(user_agent)
    }
}

/// Truncates IPv4 to its /24 and IPv6 to its /48. A /64 is typically a single subscriber, so it
/// would identify a household rather than a network.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultIpMasker;

impl IpMasker for DefaultIpMasker {
    fn mask(&self, ip_address: Option<&str>) -> Option<String> {
        let address: IpAddr = ip_address?.trim().parse().ok()?;
        Some(match address {
            IpAddr::V4(v4) => {
                let [a, b, c, _] = v4.octets();
                IpAddr::from([a, b, c, 0]).to_string()
            }
            IpAddr::V6(v6) => {
                let mut octets = v6.octets();
                octets[6..].fill(0);
                IpAddr::from(octets).to_string()
            }
        })
    }
}

/// Builds the cookie from [`CookieConfig`].
#[derive(Clone, Debug, Default)]
pub struct DeviceCookieBuilder;

impl DeviceCookieFactory for DeviceCookieBuilder {
    fn make(&self, request: &DeviceRequest, device_id: &str) -> Cookie {
        let config = laravel::config();
        let cookie = &config.section::<crate::DeviceSessionsConfig>().cookie;
        let secure = cookie
            .secure
            .or(config.session.secure)
            .unwrap_or_else(|| config.app.env.is_production() || request.is_secure());

        Cookie::new(cookie_name(cookie), device_id)
            .max_age(i64::try_from(cookie.lifetime).unwrap_or(i64::MAX).minutes())
            .path(cookie.path.clone())
            .secure(secure)
            .http_only(cookie.http_only)
            .same_site(cookie.same_site)
    }
}

/// The configured cookie name, or `device` when it is empty.
pub(crate) fn cookie_name(cookie: &CookieConfig) -> &str {
    if cookie.name.is_empty() {
        "device"
    } else {
        &cookie.name
    }
}

/// SHA-256 as lowercase hex. A remember token is random and long, so a fast hash is enough: no one
/// can guess it from the hash.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sha256RememberTokenHasher;

impl RememberTokenHasher for Sha256RememberTokenHasher {
    fn hash(&self, token: &str) -> String {
        Sha256::digest(token.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}
