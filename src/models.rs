use std::fmt;
use std::str::FromStr;

use laravel::db::{self, AnyRow, Builder, Condition, FromRow, Value, Values, col};
use laravel::time::Timestamp;
use serde::Serialize;

use crate::config::DeviceSessionsConfig;
use crate::key::Key;

/// The kind of client a device row stands for. Browsers are the only kind so far; the column
/// leaves room for others, such as API clients.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceType {
    #[default]
    Web,
}

impl DeviceType {
    /// The value stored in the `type` column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
        }
    }
}

impl FromStr for DeviceType {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "web" => Ok(Self::Web),
            other => Err(format!("unknown device type `{other}`")),
        }
    }
}

impl fmt::Display for DeviceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The operating system family of a device. Presentation, such as icons and labels, is left to
/// the application; this only classifies the platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceOsFamily {
    Android,
    Ios,
    Linux,
    MacOs,
    Unknown,
    Windows,
}

impl DeviceOsFamily {
    /// The value stored in the `os_family` column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Android => "android",
            Self::Ios => "ios",
            Self::Linux => "linux",
            Self::MacOs => "macos",
            Self::Unknown => "unknown",
            Self::Windows => "windows",
        }
    }

    /// Best-effort OS family from a raw User-Agent string.
    #[must_use]
    pub fn from_user_agent(user_agent: Option<&str>) -> Self {
        let Some(agent) = user_agent.filter(|agent| !agent.trim().is_empty()) else {
            return Self::Unknown;
        };
        let agent = agent.to_lowercase();

        // Android before Linux, and iOS before macOS: their user agents name the other too.
        if agent.contains("android") {
            Self::Android
        } else if agent.contains("iphone") || agent.contains("ipad") || agent.contains("ios") {
            Self::Ios
        } else if agent.contains("windows") {
            Self::Windows
        } else if agent.contains("mac os") || agent.contains("macintosh") {
            Self::MacOs
        } else if agent.contains("linux") {
            Self::Linux
        } else {
            Self::Unknown
        }
    }
}

impl FromStr for DeviceOsFamily {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "android" => Self::Android,
            "ios" => Self::Ios,
            "linux" => Self::Linux,
            "macos" => Self::MacOs,
            "unknown" => Self::Unknown,
            "windows" => Self::Windows,
            other => return Err(format!("unknown OS family `{other}`")),
        })
    }
}

impl fmt::Display for DeviceOsFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One browser a user signed in from.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct UserDevice {
    pub id: Key,
    /// The owning user's key, read from the configured foreign key column.
    pub user_id: Key,
    #[serde(rename = "type")]
    pub device_type: DeviceType,
    pub os_family: Option<DeviceOsFamily>,
    pub name: String,
    pub user_agent: Option<String>,
    /// The address after [`IpMasker`](crate::IpMasker) has run.
    pub ip_address: Option<String>,
    pub last_used_at: Option<Timestamp>,
    pub last_seen_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

/// A device-bound remember token. Only the hash of the token is stored.
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceRememberToken {
    pub id: Key,
    pub user_device_id: Key,
    pub token_hash: String,
    pub expires_at: Option<Timestamp>,
    pub last_used_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

fn parse_column<T: FromStr<Err = String>>(row: &AnyRow, column: &str) -> laravel::Result<T> {
    let text: String = row.try_get(column)?;
    text.parse()
        .map_err(|error: String| laravel::Error::msg(format!("column `{column}`: {error}")))
}

impl FromRow for UserDevice {
    fn from_row(row: &AnyRow) -> laravel::Result<Self> {
        Ok(Self {
            id: row.try_get("id")?,
            user_id: row.try_get("user_id")?,
            device_type: parse_column(row, "type")?,
            os_family: row
                .try_get::<Option<String>>("os_family")?
                .map(|family| family.parse().unwrap_or(DeviceOsFamily::Unknown)),
            name: row.try_get("name")?,
            user_agent: row.try_get("user_agent")?,
            ip_address: row.try_get("ip_address")?,
            last_used_at: row.try_get("last_used_at")?,
            last_seen_at: row.try_get("last_seen_at")?,
            revoked_at: row.try_get("revoked_at")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

impl FromRow for DeviceRememberToken {
    fn from_row(row: &AnyRow) -> laravel::Result<Self> {
        Ok(Self {
            id: row.try_get("id")?,
            user_device_id: row.try_get("user_device_id")?,
            token_hash: row.try_get("token_hash")?,
            expires_at: row.try_get("expires_at")?,
            last_used_at: row.try_get("last_used_at")?,
            revoked_at: row.try_get("revoked_at")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

/// The current time, as the timestamp columns store it.
pub(crate) fn now() -> Timestamp {
    laravel::now().timestamp()
}

/// Insert `row` into `table` and return the new row's key: the generated UUID or ULID, or the key
/// the database assigned.
async fn insert(table: &str, row: Values, config: &DeviceSessionsConfig) -> laravel::Result<Key> {
    let now = now();
    let row = row.set("created_at", now).set("updated_at", now);
    match Key::generate(config.keys.primary) {
        Some(key) => {
            db::table(table)
                .insert(row.set("id", key.bind(config.keys.primary)))
                .await?;
            Ok(key)
        }
        None => Ok(Key::Int(db::table(table).insert_get_id(row, "id").await?)),
    }
}

impl UserDevice {
    /// Every column, with the configured user foreign key read as `user_id`.
    pub(crate) fn query(config: &DeviceSessionsConfig) -> Builder {
        db::table(config.tables.devices.as_str()).select((
            "id",
            col(config.columns.user_foreign_key.as_str()).alias("user_id"),
            "type",
            "os_family",
            "name",
            "user_agent",
            "ip_address",
            "last_used_at",
            "last_seen_at",
            "revoked_at",
            "created_at",
            "updated_at",
        ))
    }

    pub(crate) fn table(config: &DeviceSessionsConfig) -> Builder {
        db::table(config.tables.devices.as_str())
    }

    pub(crate) fn is(id: &Key, config: &DeviceSessionsConfig) -> Condition {
        col("id").eq(id.bind(config.keys.primary))
    }

    pub(crate) fn owned_by(user: &Key, config: &DeviceSessionsConfig) -> Condition {
        col(config.columns.user_foreign_key.as_str()).eq(user.bind(config.keys.user))
    }

    pub(crate) fn active() -> Condition {
        col("revoked_at").is_null()
    }

    /// The active web device `id` of `user`.
    pub(crate) async fn find_active_web(
        id: &Key,
        user: &Key,
        config: &DeviceSessionsConfig,
    ) -> laravel::Result<Option<Self>> {
        Self::query(config)
            .filter(Self::is(id, config))
            .filter(Self::owned_by(user, config))
            .filter(col("type").eq(DeviceType::Web.as_str()))
            .filter(Self::active())
            .first()
            .await
    }

    /// Find the device with the key `id`, revoked or not.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn find(id: &Key) -> laravel::Result<Option<Self>> {
        let config = crate::config::settings();
        Self::query(&config)
            .filter(Self::is(id, &config))
            .first()
            .await
    }

    /// Store a new web device for `user` and return it.
    pub(crate) async fn create(
        user: &Key,
        name: String,
        config: &DeviceSessionsConfig,
    ) -> laravel::Result<Self> {
        let row = Values::new()
            .set(
                &config.columns.user_foreign_key,
                user.bind(config.keys.user),
            )
            .set("type", DeviceType::Web.as_str())
            .set("name", name);
        let id = insert(&config.tables.devices, row, config).await?;
        Self::query(config)
            .filter(Self::is(&id, config))
            .first()
            .await?
            .ok_or_else(|| laravel::Error::msg("the device just created can't be found"))
    }

    /// Write `values` to the device and stamp `updated_at`.
    pub(crate) async fn update(
        &self,
        values: Values,
        config: &DeviceSessionsConfig,
    ) -> laravel::Result<()> {
        Self::table(config)
            .filter(Self::is(&self.id, config))
            .update(values.set("updated_at", now()))
            .await?;
        Ok(())
    }

    /// The device's remember tokens, revoked or not, oldest first.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn remember_tokens(&self) -> laravel::Result<Vec<DeviceRememberToken>> {
        let config = crate::config::settings();
        DeviceRememberToken::of_device(&self.id, &config)
            .order_by(col("id").asc())
            .get()
            .await
    }

    /// Whether the device has been revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }
}

impl DeviceRememberToken {
    pub(crate) fn of_device(device: &Key, config: &DeviceSessionsConfig) -> Builder {
        db::table(config.tables.remember_tokens.as_str())
            .filter(col("user_device_id").eq(device.bind(config.keys.primary)))
    }

    /// Revoke the active tokens of every device in `devices` at `at`.
    pub(crate) async fn revoke_for(
        devices: &[Key],
        at: Timestamp,
        config: &DeviceSessionsConfig,
    ) -> laravel::Result<()> {
        if devices.is_empty() {
            return Ok(());
        }
        let ids: Vec<Value<'static>> = devices
            .iter()
            .map(|device| device.bind(config.keys.primary))
            .collect();
        db::table(config.tables.remember_tokens.as_str())
            .filter(col("user_device_id").is_in(ids))
            .filter(col("revoked_at").is_null())
            .update(Values::new().set("revoked_at", at).set("updated_at", at))
            .await?;
        Ok(())
    }

    /// Store a token for `device`.
    pub(crate) async fn create(
        device: &Key,
        token_hash: String,
        expires_at: Option<Timestamp>,
        config: &DeviceSessionsConfig,
    ) -> laravel::Result<Key> {
        let row = Values::new()
            .set("user_device_id", device.bind(config.keys.primary))
            .set("token_hash", token_hash)
            .set("last_used_at", now())
            .set("expires_at", expires_at);
        insert(&config.tables.remember_tokens, row, config).await
    }
}
