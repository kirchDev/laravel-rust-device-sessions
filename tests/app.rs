mod common;

use common::{CHROME_ON_WINDOWS, UlidUser, UuidUser, count, user};
use laravel::db::{self, col};
use laravel::model::create;
use laravel::testing::prelude::*;
use laravel_device_sessions::{
    DeviceRequest, DeviceResolver, DeviceSessionsConfig, Key, KeyType, UserDevice, list_devices,
    revoke_device,
};
use serde_json::json;

async fn session_login(app: &Application) -> laravel::testing::TestResponse {
    app.post("/login")
        .header("user-agent", CHROME_ON_WINDOWS)
        .json(json!({ "email": "test@example.com", "password": "password" }))
        .await
}

fn set_cookie(response: &laravel::testing::TestResponse, name: &str) -> cookie::Cookie<'static> {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| cookie::Cookie::parse(value.to_str().ok()?.to_owned()).ok())
        .find(|cookie| cookie.name() == name)
        .expect("the cookie")
}

#[laravel::test(app = common::create)]
async fn tracking_creates_the_device_and_queues_its_cookie(
    app: Application,
) -> laravel::Result<()> {
    user("test@example.com").await?;
    let login = session_login(&app).await;

    let tracked = app
        .get("/tracked")
        .header("user-agent", CHROME_ON_WINDOWS)
        .with_cookies_from(&login)
        .await;

    tracked.assert_ok();
    let device = tracked.cookie("device").expect("a device cookie");
    tracked.assert_see(&format!("{device}|{device}"));
    let stored = &db::table("user_devices").get::<UserDevice>().await?[0];
    assert!(stored.last_seen_at.is_some());
    assert_eq!(stored.ip_address.as_deref(), Some("127.0.0.0"));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn tracking_reuses_the_device_of_its_cookie(app: Application) -> laravel::Result<()> {
    user("test@example.com").await?;
    let login = session_login(&app).await;
    let first = app.get("/tracked").with_cookies_from(&login).await;

    let second = app.get("/tracked").with_cookies_from(&first).await;

    second.assert_ok().assert_cookie_missing("device");
    assert_eq!(count("user_devices").await?, 1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn guests_arent_tracked(app: Application) -> laravel::Result<()> {
    let response = app.get("/tracked").await;

    assert!(!response.status().is_success());
    response.assert_cookie_missing("device");
    assert_eq!(count("user_devices").await?, 0);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_device_cookie_carries_the_configured_attributes(
    app: Application,
) -> laravel::Result<()> {
    user("test@example.com").await?;
    let login = session_login(&app).await;

    let tracked = app.get("/tracked").with_cookies_from(&login).await;

    let cookie = set_cookie(&tracked, "device");
    assert_eq!(cookie.path(), Some("/"));
    assert_eq!(cookie.http_only(), Some(true));
    assert_eq!(cookie.same_site(), Some(cookie::SameSite::Lax));
    assert_ne!(cookie.secure(), Some(true), "plain HTTP outside production");
    assert_eq!(
        cookie.max_age(),
        Some(cookie::time::Duration::minutes(525_600))
    );
    Ok(())
}

fn custom_cookie() -> Application {
    common::configure()
        .with_envs([
            ("DEVICE_SESSIONS_COOKIE_NAME", "browser"),
            ("DEVICE_SESSIONS_COOKIE_LIFETIME", "60"),
            ("DEVICE_SESSIONS_COOKIE_PATH", "/app"),
            ("DEVICE_SESSIONS_COOKIE_SAME_SITE", "strict"),
            ("DEVICE_SESSIONS_COOKIE_SECURE", "true"),
            ("DEVICE_SESSIONS_COOKIE_HTTP_ONLY", "false"),
        ])
        .create()
}

#[laravel::test(app = custom_cookie)]
async fn the_cookie_follows_its_environment(app: Application) -> laravel::Result<()> {
    user("test@example.com").await?;
    let login = session_login(&app).await;

    let tracked = app.get("/tracked").with_cookies_from(&login).await;

    tracked.assert_cookie_missing("device");
    let cookie = set_cookie(&tracked, "browser");
    assert_eq!(cookie.path(), Some("/app"));
    assert_ne!(cookie.http_only(), Some(true));
    assert_eq!(cookie.secure(), Some(true));
    assert_eq!(cookie.same_site(), Some(cookie::SameSite::Strict));
    assert_eq!(cookie.max_age(), Some(cookie::time::Duration::minutes(60)));
    Ok(())
}

fn configured_by_env() -> Application {
    common::unmigrated()
        .with_envs([
            ("DEVICE_SESSIONS_TABLE_USERS", "accounts"),
            ("DEVICE_SESSIONS_TABLE_DEVICES", "browsers"),
            ("DEVICE_SESSIONS_TABLE_REMEMBER_TOKENS", "browser_tokens"),
            ("DEVICE_SESSIONS_COLUMN_USER_FOREIGN_KEY", "account_id"),
            ("DEVICE_SESSIONS_PRIMARY_KEY_TYPE", "ulid"),
            ("DEVICE_SESSIONS_USER_KEY_TYPE", "uuid"),
            ("DEVICE_SESSIONS_CACHE_STORE", "memory"),
            ("DEVICE_SESSIONS_CACHE_KEY_PREFIX", "devices"),
            ("DEVICE_SESSIONS_CACHE_BOOTSTRAP_TTL", "30"),
            ("DEVICE_SESSIONS_CACHE_LAST_SEEN_THROTTLE", "120"),
            ("DEVICE_SESSIONS_REMEMBER_LIFETIME", "43200"),
            ("DEVICE_SESSIONS_EVENTS_ENABLED", "false"),
            (
                "DEVICE_SESSIONS_EVENTS_REVOKE_OTHER_DEVICES_ON_OTHER_DEVICE_LOGOUT",
                "false",
            ),
            ("DEVICE_SESSIONS_PRUNE_RETENTION_DAYS", "30"),
        ])
        .create()
}

#[laravel::test(app = configured_by_env)]
async fn every_setting_reads_its_environment_variable() {
    let config = laravel::config().section::<DeviceSessionsConfig>().clone();

    assert_eq!(config.tables.users, "accounts");
    assert_eq!(config.tables.devices, "browsers");
    assert_eq!(config.tables.remember_tokens, "browser_tokens");
    assert_eq!(config.columns.user_foreign_key, "account_id");
    assert_eq!(config.keys.primary, KeyType::Ulid);
    assert_eq!(config.keys.user, KeyType::Uuid);
    assert_eq!(config.cache.store.as_deref(), Some("memory"));
    assert_eq!(config.cache.key_prefix, "devices");
    assert_eq!(config.cache.bootstrap_ttl, 30);
    assert_eq!(config.cache.last_seen_throttle, 120);
    assert_eq!(config.remember.lifetime, Some(43_200));
    assert!(!config.events.enabled);
    assert!(!config.events.revokes_other_devices());
    assert_eq!(config.prune.retention_days, 30);
}

#[test]
fn the_defaults_match_the_documented_ones() {
    let config = DeviceSessionsConfig::default();

    assert_eq!(config.tables.users, "users");
    assert_eq!(config.tables.devices, "user_devices");
    assert_eq!(config.tables.remember_tokens, "user_device_remember_tokens");
    assert_eq!(config.columns.user_foreign_key, "user_id");
    assert_eq!(config.keys.primary, KeyType::Id);
    assert_eq!(config.keys.user, KeyType::Id);
    assert_eq!(config.cookie.name, "device");
    assert_eq!(config.cookie.lifetime, 525_600);
    assert_eq!(config.cookie.path, "/");
    assert_eq!(config.cookie.secure, None);
    assert!(config.cookie.http_only);
    assert_eq!(config.cache.store, None);
    assert_eq!(config.cache.key_prefix, "device_sessions");
    assert_eq!(config.cache.bootstrap_ttl, 60);
    assert_eq!(config.cache.last_seen_throttle, 60);
    assert_eq!(config.remember.lifetime, None);
    assert!(config.events.enabled);
    assert!(config.events.revokes_other_devices());
    assert_eq!(config.prune.retention_days, 180);
}

fn renamed() -> Application {
    common::changing(common::configure(), |config| {
        config.tables.devices = "browsers".to_owned();
        config.tables.remember_tokens = "browser_tokens".to_owned();
        config.columns.user_foreign_key = "account_id".to_owned();
    })
    .create()
}

#[laravel::test(app = renamed)]
async fn tables_and_the_user_column_can_be_renamed(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let login = app
        .post("/login")
        .json(json!({ "email": "test@example.com", "password": "password", "remember": true }))
        .await;
    login.assert_ok();

    assert_eq!(count("browsers").await?, 1);
    assert_eq!(count("browser_tokens").await?, 1);
    let owner: Option<i64> = db::table("browsers").value("account_id").await?;
    assert_eq!(owner, Some(user.id));
    assert_eq!(list_devices(&user).await?.len(), 1);
    let names = common::schema().await?;
    assert!(!names.contains(&"user_devices".to_owned()));
    // The named indexes keep their names, so they stay the same across both packages.
    assert!(
        names.contains(&"user_devices_user_type_index".to_owned()),
        "{names:?}"
    );
    assert!(
        names.contains(&"browsers_revoked_at_index".to_owned()),
        "{names:?}"
    );

    app.get("/whoami")
        .cookie(
            "remember_web",
            login.cookie("remember_web").expect("remembered"),
        )
        .cookie("device", login.cookie("device").expect("a device"))
        .await
        .assert_see(&user.id.to_string());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_schema_matches_the_php_package() -> laravel::Result<()> {
    let names = common::schema().await?;
    for expected in [
        "user_devices",
        "user_devices_user_type_index",
        "user_devices_user_index",
        "user_devices_os_family_index",
        "user_devices_last_used_at_index",
        "user_devices_last_seen_at_index",
        "user_devices_revoked_at_index",
        "user_device_remember_tokens",
        "remember_tokens_device_index",
        "user_device_remember_tokens_token_hash_index",
        "user_device_remember_tokens_expires_at_index",
        "user_device_remember_tokens_revoked_at_index",
    ] {
        assert!(
            names.contains(&expected.to_owned()),
            "missing {expected}: {names:?}"
        );
    }

    let migrations: Vec<String> = db::table("migrations")
        .order_by(col("id").asc())
        .pluck("migration")
        .await?;
    assert!(migrations.contains(&"0001_01_01_000001_create_user_devices_table".to_owned()));
    assert!(
        migrations
            .contains(&"0001_01_01_000002_create_user_device_remember_tokens_table".to_owned())
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn deleting_a_user_deletes_its_devices_and_tokens() -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    common::device(&user, "A").await?;

    db::table("users")
        .filter(col("id").eq(user.id))
        .delete()
        .await?;

    assert_eq!(count("user_devices").await?, 0);
    assert_eq!(count("user_device_remember_tokens").await?, 0);
    Ok(())
}

#[laravel::test(app = common::with_uuid_keys)]
async fn uuid_keys_work_end_to_end(app: Application) -> laravel::Result<()> {
    let user = create!(UuidUser {
        id: laravel::str::uuid(),
        name: "Test",
        email: "test@example.com",
        password: "password",
    })
    .await?;

    let login = app
        .post("/login")
        .json(json!({ "email": "test@example.com", "password": "password", "remember": true }))
        .await;
    login.assert_ok();
    let device = login.cookie("device").expect("a device cookie");

    assert!(Key::parse(&device, KeyType::Uuid).is_some(), "{device}");
    assert!(Key::parse(&device, KeyType::Id).is_none());
    app.get("/whoami")
        .cookie(
            "remember_web",
            login.cookie("remember_web").expect("remembered"),
        )
        .cookie("device", &device)
        .await
        .assert_see(&user.id.to_string());
    assert!(revoke_device(&user, &device).await?);
    assert!(!revoke_device(&user, "42").await?, "an integer is no UUID");
    Ok(())
}

#[laravel::test(app = common::with_ulid_keys)]
async fn ulid_keys_work_end_to_end() -> laravel::Result<()> {
    let user = create!(UlidUser {
        id: laravel::str::ulid(),
        name: "Test",
        email: "test@example.com",
        password: "password",
    })
    .await?;
    let request = DeviceRequest::builder()
        .user_agent(CHROME_ON_WINDOWS)
        .build();

    let device = laravel::resolve::<dyn DeviceResolver>()
        .await?
        .resolve_or_create(&Key::of_user(&user)?, &request)
        .await?;

    let id = device.id.to_string();
    assert_eq!(id.len(), 26, "{id}");
    assert!(Key::parse(&id, KeyType::Ulid).is_some());
    assert_eq!(list_devices(&user).await?.len(), 1);
    assert!(revoke_device(&user, &id).await?);
    Ok(())
}

async fn boot_error(change: impl FnOnce(&mut DeviceSessionsConfig) + 'static) -> String {
    common::changing(common::unmigrated(), change)
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string()
}

#[laravel::test]
async fn an_invalid_table_name_stops_the_application_from_booting() {
    let error = boot_error(|config| {
        config.tables.devices = "devices; DROP TABLE users".to_owned();
    })
    .await;
    assert!(
        error.contains("DeviceSessionsConfig::tables.devices is invalid"),
        "{error}"
    );
}

#[laravel::test]
async fn an_invalid_column_name_stops_the_application_from_booting() {
    let error = boot_error(|config| config.columns.user_foreign_key = String::new()).await;
    assert!(error.contains("columns.user_foreign_key"), "{error}");
}

#[laravel::test]
async fn one_table_for_devices_and_tokens_stops_the_application_from_booting() {
    let error = boot_error(|config| {
        config.tables.remember_tokens = config.tables.devices.clone();
    })
    .await;
    assert!(error.contains("need a table each"), "{error}");
}

#[laravel::test]
async fn an_invalid_cookie_name_stops_the_application_from_booting() {
    let error = boot_error(|config| config.cookie.name = "my device".to_owned()).await;
    assert!(error.contains("cookie.name"), "{error}");
}

fn secure_sessions() -> Application {
    common::configure()
        .with_config(|config, _| config.session.secure = Some(true))
        .create()
}

#[laravel::test(app = secure_sessions)]
async fn the_cookie_is_secure_when_the_session_cookie_is(app: Application) -> laravel::Result<()> {
    user("test@example.com").await?;
    let login = session_login(&app).await;

    let tracked = app.get("/tracked").with_cookies_from(&login).await;

    assert_eq!(set_cookie(&tracked, "device").secure(), Some(true));
    Ok(())
}

#[test]
fn keys_parse_to_the_form_the_columns_hold() {
    let ulid = laravel::str::ulid().to_string();
    let uuid = laravel::str::uuid().to_string();

    assert_eq!(ulid, ulid.to_lowercase());
    for (text, kind) in [(ulid, KeyType::Ulid), (uuid, KeyType::Uuid)] {
        assert_eq!(
            Key::parse(&format!(" {} ", text.to_uppercase()), kind),
            Some(Key::from(text))
        );
    }
}
