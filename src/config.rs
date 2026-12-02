use std::fmt;
use std::str::FromStr;

use laravel::config::{Env, Section};
use laravel::cookie::SameSite;

/// The package's config section. Every setting reads an environment variable named after its
/// path, `DEVICE_SESSIONS_<SECTION>_<KEY>`; an application changes any of them in its config
/// callback:
///
/// ```ignore
/// Application::configure().with_config(|config, _| {
///     let sessions = config.section_mut::<laravel_device_sessions::DeviceSessionsConfig>();
///     sessions.cookie.name = "browser".to_owned();
///     sessions.keys.primary = laravel_device_sessions::KeyType::Uuid;
/// });
/// ```
///
/// Table names, the user foreign key and key types shape the migrations, so set them before
/// migrating.
#[derive(Clone, Debug, Section)]
pub struct DeviceSessionsConfig {
    #[env(with = Tables::from_env)]
    pub tables: Tables,
    #[env(with = Columns::from_env)]
    pub columns: Columns,
    #[env(with = Keys::from_env)]
    pub keys: Keys,
    #[env(with = CookieConfig::from_env)]
    pub cookie: CookieConfig,
    #[env(with = CacheConfig::from_env)]
    pub cache: CacheConfig,
    #[env(with = RememberConfig::from_env)]
    pub remember: RememberConfig,
    #[env(with = EventsConfig::from_env)]
    pub events: EventsConfig,
    #[env(with = PruneConfig::from_env)]
    pub prune: PruneConfig,
}

/// The package's table names, and the users table the device foreign key references.
#[derive(Clone, Debug)]
pub struct Tables {
    /// `DEVICE_SESSIONS_TABLE_USERS`, default `users`.
    pub users: String,
    /// `DEVICE_SESSIONS_TABLE_DEVICES`, default `user_devices`.
    pub devices: String,
    /// `DEVICE_SESSIONS_TABLE_REMEMBER_TOKENS`, default `user_device_remember_tokens`.
    pub remember_tokens: String,
}

impl Default for Tables {
    fn default() -> Self {
        Self {
            users: "users".to_owned(),
            devices: "user_devices".to_owned(),
            remember_tokens: "user_device_remember_tokens".to_owned(),
        }
    }
}

impl Tables {
    fn from_env(env: &Env) -> Option<Self> {
        let default = Self::default();
        Some(Self {
            users: env
                .get("DEVICE_SESSIONS_TABLE_USERS")
                .unwrap_or(default.users),
            devices: env
                .get("DEVICE_SESSIONS_TABLE_DEVICES")
                .unwrap_or(default.devices),
            remember_tokens: env
                .get("DEVICE_SESSIONS_TABLE_REMEMBER_TOKENS")
                .unwrap_or(default.remember_tokens),
        })
    }
}

/// Column names the application may change.
#[derive(Clone, Debug)]
pub struct Columns {
    /// The device table's column that references the user. `DEVICE_SESSIONS_COLUMN_USER_FOREIGN_KEY`,
    /// default `user_id`.
    pub user_foreign_key: String,
}

impl Default for Columns {
    fn default() -> Self {
        Self {
            user_foreign_key: "user_id".to_owned(),
        }
    }
}

impl Columns {
    fn from_env(env: &Env) -> Option<Self> {
        Some(Self {
            user_foreign_key: env
                .get("DEVICE_SESSIONS_COLUMN_USER_FOREIGN_KEY")
                .unwrap_or_else(|| Self::default().user_foreign_key),
        })
    }
}

/// The column type of each kind of key.
#[derive(Clone, Copy, Debug, Default)]
pub struct Keys {
    /// The `id` of devices and remember tokens. `DEVICE_SESSIONS_PRIMARY_KEY_TYPE`.
    pub primary: KeyType,
    /// The key of the users table, which the device foreign key must match.
    /// `DEVICE_SESSIONS_USER_KEY_TYPE`.
    pub user: KeyType,
}

impl Keys {
    fn from_env(env: &Env) -> Option<Self> {
        Some(Self {
            primary: env
                .get("DEVICE_SESSIONS_PRIMARY_KEY_TYPE")
                .unwrap_or_default(),
            user: env.get("DEVICE_SESSIONS_USER_KEY_TYPE").unwrap_or_default(),
        })
    }
}

/// How a key is stored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyType {
    /// An unsigned big integer, auto-incrementing as a primary key.
    #[default]
    Id,
    /// A UUID; new primary keys are time-ordered (version 7).
    Uuid,
    /// A ULID.
    Ulid,
}

impl FromStr for KeyType {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "id" => Ok(Self::Id),
            "uuid" => Ok(Self::Uuid),
            "ulid" => Ok(Self::Ulid),
            other => Err(format!("expected `id`, `uuid` or `ulid`, found `{other}`")),
        }
    }
}

impl fmt::Display for KeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Id => "id",
            Self::Uuid => "uuid",
            Self::Ulid => "ulid",
        })
    }
}

/// The long-lived cookie that binds a browser to its device row.
#[derive(Clone, Debug)]
pub struct CookieConfig {
    /// `DEVICE_SESSIONS_COOKIE_NAME`, default `device`.
    pub name: String,
    /// In minutes. `DEVICE_SESSIONS_COOKIE_LIFETIME`, default a year.
    pub lifetime: u64,
    /// `DEVICE_SESSIONS_COOKIE_PATH`, default `/`.
    pub path: String,
    /// `DEVICE_SESSIONS_COOKIE_SAME_SITE`, default `lax`.
    pub same_site: SameSite,
    /// `DEVICE_SESSIONS_COOKIE_SECURE`. `None` follows the session's `secure` setting, and without
    /// one sends the cookie over HTTPS only in production or when the request came over HTTPS.
    pub secure: Option<bool>,
    /// `DEVICE_SESSIONS_COOKIE_HTTP_ONLY`, default `true`.
    pub http_only: bool,
}

impl Default for CookieConfig {
    fn default() -> Self {
        Self {
            name: "device".to_owned(),
            lifetime: 60 * 24 * 365,
            path: "/".to_owned(),
            same_site: SameSite::Lax,
            secure: None,
            http_only: true,
        }
    }
}

impl CookieConfig {
    fn from_env(env: &Env) -> Option<Self> {
        let default = Self::default();
        Some(Self {
            name: env
                .get("DEVICE_SESSIONS_COOKIE_NAME")
                .unwrap_or(default.name),
            lifetime: env
                .get("DEVICE_SESSIONS_COOKIE_LIFETIME")
                .unwrap_or(default.lifetime),
            path: env
                .get("DEVICE_SESSIONS_COOKIE_PATH")
                .unwrap_or(default.path),
            same_site: env
                .get("DEVICE_SESSIONS_COOKIE_SAME_SITE")
                .unwrap_or(default.same_site),
            secure: env.get("DEVICE_SESSIONS_COOKIE_SECURE"),
            http_only: env
                .get("DEVICE_SESSIONS_COOKIE_HTTP_ONLY")
                .unwrap_or(default.http_only),
        })
    }
}

/// The cache entries the package keeps.
#[derive(Clone, Debug)]
pub struct CacheConfig {
    /// The cache store, `None` for the default one. `DEVICE_SESSIONS_CACHE_STORE`.
    pub store: Option<String>,
    /// `DEVICE_SESSIONS_CACHE_KEY_PREFIX`, default `device_sessions`.
    pub key_prefix: String,
    /// How long, in seconds, the device resolved for a user and session is remembered until the
    /// device cookie comes back. It bridges the gap between a login and a two-factor challenge.
    /// `DEVICE_SESSIONS_CACHE_BOOTSTRAP_TTL`, default 60.
    pub bootstrap_ttl: u64,
    /// The least time, in seconds, between two last-seen writes for one device.
    /// `DEVICE_SESSIONS_CACHE_LAST_SEEN_THROTTLE`, default 60.
    pub last_seen_throttle: u64,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            store: None,
            key_prefix: "device_sessions".to_owned(),
            bootstrap_ttl: 60,
            last_seen_throttle: 60,
        }
    }
}

impl CacheConfig {
    fn from_env(env: &Env) -> Option<Self> {
        let default = Self::default();
        Some(Self {
            store: env.get("DEVICE_SESSIONS_CACHE_STORE"),
            key_prefix: env
                .get("DEVICE_SESSIONS_CACHE_KEY_PREFIX")
                .unwrap_or(default.key_prefix),
            bootstrap_ttl: env
                .get("DEVICE_SESSIONS_CACHE_BOOTSTRAP_TTL")
                .unwrap_or(default.bootstrap_ttl),
            last_seen_throttle: env
                .get("DEVICE_SESSIONS_CACHE_LAST_SEEN_THROTTLE")
                .unwrap_or(default.last_seen_throttle),
        })
    }
}

/// Device-bound remember tokens.
#[derive(Clone, Debug, Default)]
pub struct RememberConfig {
    /// Minutes until a newly issued token expires; `None` keeps it until it is revoked or rotated
    /// by the next login. `DEVICE_SESSIONS_REMEMBER_LIFETIME`.
    pub lifetime: Option<u64>,
}

impl RememberConfig {
    fn from_env(env: &Env) -> Option<Self> {
        Some(Self {
            lifetime: env.get("DEVICE_SESSIONS_REMEMBER_LIFETIME"),
        })
    }
}

/// Reactions to the framework's own authentication events.
#[derive(Clone, Debug)]
pub struct EventsConfig {
    /// `DEVICE_SESSIONS_EVENTS_ENABLED`, default `true`.
    pub enabled: bool,
    /// Revoke every other device when `Auth::update_password` signs the user out of their other
    /// sessions. `DEVICE_SESSIONS_EVENTS_REVOKE_OTHER_DEVICES_ON_OTHER_DEVICE_LOGOUT`, default
    /// `true`.
    pub revoke_other_devices_on_other_device_logout: bool,
}

impl Default for EventsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            revoke_other_devices_on_other_device_logout: true,
        }
    }
}

impl EventsConfig {
    fn from_env(env: &Env) -> Option<Self> {
        let default = Self::default();
        Some(Self {
            enabled: env
                .get("DEVICE_SESSIONS_EVENTS_ENABLED")
                .unwrap_or(default.enabled),
            revoke_other_devices_on_other_device_logout: env
                .get("DEVICE_SESSIONS_EVENTS_REVOKE_OTHER_DEVICES_ON_OTHER_DEVICE_LOGOUT")
                .unwrap_or(default.revoke_other_devices_on_other_device_logout),
        })
    }

    /// Whether changing the password revokes the user's other devices: both switches must be on.
    #[must_use]
    pub const fn revokes_other_devices(&self) -> bool {
        self.enabled && self.revoke_other_devices_on_other_device_logout
    }
}

/// The `device-sessions:prune` command.
#[derive(Clone, Debug)]
pub struct PruneConfig {
    /// Days a revoked device is kept before the command deletes it.
    /// `DEVICE_SESSIONS_PRUNE_RETENTION_DAYS`, default 180.
    pub retention_days: u64,
}

impl Default for PruneConfig {
    fn default() -> Self {
        Self {
            retention_days: 180,
        }
    }
}

impl PruneConfig {
    fn from_env(env: &Env) -> Option<Self> {
        Some(Self {
            retention_days: env
                .get("DEVICE_SESSIONS_PRUNE_RETENTION_DAYS")
                .unwrap_or_else(|| Self::default().retention_days),
        })
    }
}

impl DeviceSessionsConfig {
    /// Every configured table and column name, each with the setting it comes from.
    pub(crate) fn identifiers(&self) -> [(&'static str, &str); 4] {
        [
            ("tables.users", &self.tables.users),
            ("tables.devices", &self.tables.devices),
            ("tables.remember_tokens", &self.tables.remember_tokens),
            ("columns.user_foreign_key", &self.columns.user_foreign_key),
        ]
    }
}

/// The package config the application set up.
pub(crate) fn settings() -> DeviceSessionsConfig {
    laravel::config().section::<DeviceSessionsConfig>().clone()
}
