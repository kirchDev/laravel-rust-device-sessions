//! The test application each test boots its own copy of, the host users it signs in, and the
//! routes that drive the session guard the way a browser would.
#![allow(dead_code)]

use laravel::auth::{
    Auth, Authenticatable, Authenticate, RememberToken, TwoFactor, TwoFactorCredentials,
};
use laravel::config::database::ConnectionConfig;
use laravel::crypt::Encrypted;
use laravel::db::{self, DatabaseManager, values};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::{Password, PasswordHash};
use laravel::http::Request;
use laravel::model::{self, create, model};
use laravel::str::{Ulid, Uuid};
use laravel::testing::prelude::*;
use laravel::validation::Valid;
use laravel_device_sessions::{
    DeviceAwareUsers, DeviceRequest, DeviceSessionsConfig, DeviceSessionsServiceProvider,
    HasDeviceSessions, KeyType, RemembersDevices, TrackDevice, UserDevice, bind_device,
};

/// A host user keyed by an integer.
#[model(table = "users")]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    #[serde(skip)]
    pub two_factor: Option<Encrypted<TwoFactorCredentials>>,
}

/// A host user keyed by a UUID.
#[model(table = "users")]
#[derive(Authenticatable)]
pub struct UuidUser {
    pub id: Uuid,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

/// A host user keyed by a ULID.
#[model(table = "users")]
#[derive(Authenticatable)]
pub struct UlidUser {
    pub id: Ulid,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

macro_rules! remembers_devices {
    ($($user:ty),+) => {$(
        impl RemembersDevices for $user {
            fn set_remember_token(&mut self, token: Option<RememberToken>) {
                self.remember_token = token;
            }
        }
    )+};
}

remembers_devices!(User, UuidUser, UlidUser);

laravel::db::migrations!(fn migrations = "tests/migrations");

pub const CHROME_ON_WINDOWS: &str = "Mozilla/5.0 (Windows NT 10.0; Win64) Chrome/120.0";

/// One in-memory SQLite database for the whole test: a second connection would open a second,
/// empty database.
fn memory() -> ConnectionConfig {
    let mut connection =
        ConnectionConfig::new("sqlite::memory:").initialize("PRAGMA foreign_keys = ON");
    connection.max_connections = 1;
    connection.idle_timeout = None;
    connection.max_lifetime = None;
    connection
}

/// The test application without migrating its database, for tests about booting.
pub fn unmigrated() -> ApplicationBuilder {
    unmigrated_for::<User>()
}

fn unmigrated_for<U: RemembersDevices>() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(DeviceSessionsServiceProvider::<U>::new());
        })
        .with_config(|config, _| {
            config.database.default = "primary".into();
            config.database.add_connection("primary", memory());
        })
        .with_migrations(migrations())
}

/// The application with integer user keys, signing `User`s in through the device-aware provider.
pub fn configure() -> ApplicationBuilder {
    unmigrated()
        .with_auth(|auth, _| {
            auth.session::<DeviceAwareUsers<model::Users<User>>>()
                // The challenge page is found per crate, and each test file is one.
                .discover(env!("CARGO_CRATE_NAME"));
        })
        .with_middleware(|middleware, _| {
            middleware.stateful_api();
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get("/whoami", whoami);
                route
                    .get("/tracked", tracked)
                    .middleware(TrackDevice::<User>::new());
            });
            routing.web(|route| {
                route.post("/login", login);
                route.post("/login/{id}", login_directly);
                route.get("/two-factor-challenge", show_challenge);
                route.post("/two-factor-challenge", complete_challenge);
                route.post("/two-factor", enable_two_factor);
                route.post("/two-factor/confirm", confirm_two_factor);
                route.post("/two-factor/disable", disable_two_factor);
                route.post("/logout", logout);
                route.post("/login-and-out", login_and_out);
                route.post("/logout/current", logout_current);
                route.post("/logout/others", logout_others);
                route.post("/password", change_password);
                route.get("/whoami", whoami);
                route.post("/challenge/{id}", challenge);
                route
                    .middleware((Authenticate, TrackDevice::<User>::new()))
                    .group(|route| {
                        route.get("/tracked", tracked);
                    });
            });
        })
        .refresh_database()
}

/// `builder` with the package config changed by `change`.
pub fn changing(
    builder: ApplicationBuilder,
    change: impl FnOnce(&mut DeviceSessionsConfig) + 'static,
) -> ApplicationBuilder {
    builder.with_config(move |config, _| change(config.section_mut::<DeviceSessionsConfig>()))
}

pub fn create() -> Application {
    configure().create()
}

/// The application with UUID device and user keys.
pub fn with_uuid_keys() -> Application {
    changing(unmigrated_for::<UuidUser>(), |config| {
        config.keys.primary = KeyType::Uuid;
        config.keys.user = KeyType::Uuid;
    })
    .with_auth(|auth, _| {
        auth.session::<DeviceAwareUsers<model::Users<UuidUser>>>();
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.post("/login", login_uuid);
            // Laravel discovers the marked page in a test file called `app` on its own.
            route.get("/two-factor-challenge", show_challenge);
            route.get("/whoami", whoami_uuid);
        });
    })
    .refresh_database()
    .create()
}

/// The application with ULID device and user keys.
pub fn with_ulid_keys() -> Application {
    changing(unmigrated_for::<UlidUser>(), |config| {
        config.keys.primary = KeyType::Ulid;
        config.keys.user = KeyType::Ulid;
    })
    .with_auth(|auth, _| {
        auth.session::<DeviceAwareUsers<model::Users<UlidUser>>>();
    })
    .refresh_database()
    .create()
}

#[laravel::input]
#[validate(anyone)]
pub struct Credentials {
    #[validate(required)]
    email: String,
    #[validate(required)]
    password: Password,
    #[serde(default)]
    remember: bool,
}

pub async fn login(auth: Auth<User>, form: Valid<Credentials>) -> laravel::Result<String> {
    let user = auth
        .attempt(&form.email, &form.password)
        .remember(form.remember)
        .await?;
    Ok(user.id.to_string())
}

pub async fn login_uuid(auth: Auth<UuidUser>, form: Valid<Credentials>) -> laravel::Result<String> {
    let user = auth
        .attempt(&form.email, &form.password)
        .remember(form.remember)
        .await?;
    Ok(user.id.to_string())
}

pub async fn logout(auth: Auth<User>) -> laravel::Result<&'static str> {
    auth.logout().await?;
    Ok("bye")
}

/// Log in and out again within one request.
pub async fn login_and_out(
    auth: Auth<User>,
    form: Valid<Credentials>,
) -> laravel::Result<&'static str> {
    auth.attempt(&form.email, &form.password)
        .remember(form.remember)
        .await?;
    auth.logout().await?;
    Ok("gone")
}

pub async fn logout_current(auth: Auth<User>) -> laravel::Result<&'static str> {
    auth.logout_current_device().await?;
    Ok("bye")
}

pub async fn logout_others(
    auth: Auth<User>,
    form: Valid<NewPassword>,
) -> laravel::Result<&'static str> {
    auth.logout_other_devices(&form.password).await?;
    Ok("only here")
}

/// Log in a user the application loaded itself, as after a sign-up or a social login.
pub async fn login_directly(auth: Auth<User>, request: Request) -> laravel::Result<&'static str> {
    let user = User::find(route_id(&request)).await?.expect("the user");
    auth.login(&user).remember(true).await?;
    Ok("hello")
}

#[laravel::input]
#[validate(anyone)]
pub struct Code {
    #[validate(required)]
    code: Password,
}

#[laravel::auth::page(two_factor_challenge)]
pub async fn show_challenge() -> &'static str {
    "code, please"
}

pub async fn complete_challenge(
    two_factor: TwoFactor<User>,
    form: Valid<Code>,
) -> laravel::Result<String> {
    Ok(two_factor.challenge(&form.code).await?.id.to_string())
}

pub async fn enable_two_factor(two_factor: TwoFactor<User>) -> laravel::Result<&'static str> {
    two_factor.enable().await?;
    Ok("scan")
}

pub async fn confirm_two_factor(
    two_factor: TwoFactor<User>,
    form: Valid<Code>,
) -> laravel::Result<&'static str> {
    two_factor.confirm(&form.code).await?;
    Ok("on")
}

pub async fn disable_two_factor(two_factor: TwoFactor<User>) -> laravel::Result<&'static str> {
    two_factor.disable().await?;
    Ok("off")
}

fn route_id(request: &Request) -> i64 {
    request
        .uri()
        .path()
        .rsplit('/')
        .next()
        .and_then(|id| id.parse().ok())
        .expect("a user id")
}

#[laravel::input]
#[validate(anyone)]
pub struct NewPassword {
    #[validate(required)]
    password: Password,
}

pub async fn change_password(
    auth: Auth<User>,
    form: Valid<NewPassword>,
) -> laravel::Result<&'static str> {
    auth.update_password(&form.password).await?;
    Ok("changed")
}

/// The signed-in user's id, or `guest`.
pub async fn whoami(auth: Auth<User>) -> laravel::Result<String> {
    Ok(auth
        .user()
        .await?
        .map_or_else(|| "guest".to_owned(), |user| user.id.to_string()))
}

pub async fn whoami_uuid(auth: Auth<UuidUser>) -> laravel::Result<String> {
    Ok(auth
        .user()
        .await?
        .map_or_else(|| "guest".to_owned(), |user| user.id.to_string()))
}

/// The current device, as the tracking middleware left it.
pub async fn tracked(auth: Auth<User>) -> laravel::Result<String> {
    let user = auth.user().await?.expect("Authenticate lets only users in");
    let current = user
        .current_device()
        .await?
        .map(|device| device.id.to_string());
    Ok(format!(
        "{}|{}",
        user.current_device_id().unwrap_or_default(),
        current.unwrap_or_default()
    ))
}

/// A two-factor challenge: the user is known, not yet logged in.
pub async fn challenge(request: Request) -> laravel::Result<String> {
    let user = User::find(route_id(&request)).await?.expect("the user");
    let device = bind_device(&user).await?.expect("inside a request");
    Ok(device.id.to_string())
}

/// A user who can log in with `password`.
pub async fn user(email: &str) -> laravel::Result<User> {
    create!(User {
        name: "Test",
        email: email,
        password: "password",
    })
    .await
}

/// A browser on Windows at 203.0.113.55, with `cookies`.
pub fn browser(cookies: &[(&str, &str)]) -> DeviceRequest {
    cookies
        .iter()
        .fold(
            DeviceRequest::builder()
                .user_agent(CHROME_ON_WINDOWS)
                .ip("203.0.113.55"),
            |builder, (name, value)| builder.cookie(*name, *value),
        )
        .build()
}

/// A device of `user` named `name` with one token, as a fixture.
pub async fn device<U: Authenticatable>(user: &U, name: &str) -> laravel::Result<UserDevice> {
    let id = serde_json::to_value(user.auth_id())?;
    let user_id = match id {
        serde_json::Value::Number(number) => number.as_i64().expect("an integer id").to_string(),
        serde_json::Value::String(text) => text,
        other => panic!("unexpected id {other}"),
    };
    let device_id = db::table("user_devices")
        .insert_get_id(
            values! { user_id: user_id.parse::<i64>().expect("an integer user"), type: "web", os_family: "unknown", name: name },
            "id",
        )
        .await?;
    db::table("user_device_remember_tokens")
        .insert(values! { user_device_id: device_id, token_hash: sha256(name) })
        .await?;
    Ok(UserDevice::find(&device_id.into())
        .await?
        .expect("the device just created"))
}

/// Stamp `column` of the device with `at`.
pub async fn set_device(
    device: &UserDevice,
    column: &str,
    at: laravel::time::Timestamp,
) -> laravel::Result<()> {
    db::table("user_devices")
        .filter(db::col("id").eq(&device.id))
        .update(laravel::db::Values::new().set(column, at))
        .await?;
    Ok(())
}

/// A device read again from the database.
pub async fn fresh(device: &UserDevice) -> UserDevice {
    UserDevice::find(&device.id)
        .await
        .expect("the query")
        .expect("the device")
}

pub fn sha256(text: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Run raw SQL on the default connection.
pub async fn statement(sql: impl Into<String>) -> laravel::Result<()> {
    laravel::resolve::<DatabaseManager>()
        .await?
        .default_connection()?
        .query(laravel::db::AssertSqlSafe(sql.into()))
        .statement()
        .await?;
    Ok(())
}

/// The names of the tables and indexes in the database.
pub async fn schema() -> laravel::Result<Vec<String>> {
    let rows = laravel::resolve::<DatabaseManager>()
        .await?
        .default_connection()?
        .query("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name")
        .select()
        .await?;
    rows.iter().map(|row| row.try_get("name")).collect()
}

/// How many rows `table` holds.
pub async fn count(table: &str) -> laravel::Result<u64> {
    db::table(table).count().await
}
