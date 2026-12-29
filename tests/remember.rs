mod common;

use common::{CHROME_ON_WINDOWS, count, sha256, user};
use laravel::db::{self, col};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_device_sessions::{DeviceRememberToken, Key, UserDevice};
use serde_json::json;

/// Log in with "remember me" from a fresh browser.
async fn remembered_login(app: &Application, agent: &str) -> TestResponse {
    app.post("/login")
        .header("user-agent", agent)
        .json(json!({ "email": "test@example.com", "password": "password", "remember": true }))
        .await
}

fn remember_cookie(response: &TestResponse) -> String {
    response.cookie("remember_web").expect("a remember cookie")
}

fn device_cookie(response: &TestResponse) -> String {
    response.cookie("device").expect("a device cookie")
}

fn token_of(remember: &str) -> String {
    serde_json::from_str::<serde_json::Value>(remember).expect("json")["token"]
        .as_str()
        .expect("a token")
        .to_owned()
}

async fn tokens() -> Vec<DeviceRememberToken> {
    db::table("user_device_remember_tokens")
        .order_by(col("id").asc())
        .get()
        .await
        .expect("the tokens")
}

#[laravel::test(app = common::create)]
async fn a_remembered_login_binds_its_token_to_a_device(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;

    let response = remembered_login(&app, CHROME_ON_WINDOWS).await;

    response.assert_ok().assert_authenticated_as(&user);
    let device_id = device_cookie(&response);
    let token = token_of(&remember_cookie(&response));
    let devices: Vec<UserDevice> = db::table("user_devices").get().await?;
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].id.to_string(), device_id);
    assert_eq!(devices[0].name, "Chrome on Windows");
    let tokens = tokens().await;
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].token_hash, sha256(&token));
    assert_eq!(tokens[0].user_device_id, devices[0].id);
    assert!(tokens[0].revoked_at.is_none());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_users_column_never_holds_the_token(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    db::table("users")
        .filter(col("id").eq(user.id))
        .update(laravel::db::values! { remember_token: "left-from-before" })
        .await?;

    let response = remembered_login(&app, CHROME_ON_WINDOWS).await;

    let column: Option<String> = db::table("users")
        .filter(col("id").eq(user.id))
        .value("remember_token")
        .await?;
    assert!(column.unwrap_or_default().is_empty());
    assert_ne!(token_of(&remember_cookie(&response)), "left-from-before");
    assert_eq!(count("user_device_remember_tokens").await?, 1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_remember_cookie_logs_in_with_its_device_cookie(
    app: Application,
) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let login = remembered_login(&app, CHROME_ON_WINDOWS).await;
    let (remember, device) = (remember_cookie(&login), device_cookie(&login));

    app.get("/whoami")
        .cookie("remember_web", &remember)
        .cookie("device", &device)
        .await
        .assert_ok()
        .assert_see(&user.id.to_string());

    let token = &tokens().await[0];
    assert!(
        token.last_used_at.is_some(),
        "restoring the login uses the token"
    );
    let device: Vec<UserDevice> = db::table("user_devices").get().await?;
    assert!(device[0].last_used_at.is_some(), "and the device");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_remember_cookie_alone_doesnt_log_in(app: Application) -> laravel::Result<()> {
    user("test@example.com").await?;
    let login = remembered_login(&app, CHROME_ON_WINDOWS).await;

    app.get("/whoami")
        .cookie("remember_web", remember_cookie(&login))
        .await
        .assert_see("guest");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn another_devices_cookie_doesnt_log_in(app: Application) -> laravel::Result<()> {
    user("test@example.com").await?;
    let first = remembered_login(&app, CHROME_ON_WINDOWS).await;
    let second = remembered_login(&app, "Mozilla/5.0 (Macintosh) Safari/605").await;
    assert_ne!(device_cookie(&first), device_cookie(&second));

    app.get("/whoami")
        .cookie("remember_web", remember_cookie(&first))
        .cookie("device", device_cookie(&second))
        .await
        .assert_see("guest");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn each_device_keeps_its_own_remembered_login(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let first = remembered_login(&app, CHROME_ON_WINDOWS).await;
    let second = remembered_login(&app, "Mozilla/5.0 (Macintosh) Safari/605").await;

    for login in [&first, &second] {
        app.get("/whoami")
            .cookie("remember_web", remember_cookie(login))
            .cookie("device", device_cookie(login))
            .await
            .assert_see(&user.id.to_string());
    }
    assert_eq!(count("user_devices").await?, 2);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn logging_in_again_on_a_device_replaces_its_token(app: Application) -> laravel::Result<()> {
    user("test@example.com").await?;
    let first = remembered_login(&app, CHROME_ON_WINDOWS).await;
    let device = device_cookie(&first);

    let again = app
        .post("/login")
        .header("user-agent", CHROME_ON_WINDOWS)
        .cookie("device", &device)
        .json(json!({ "email": "test@example.com", "password": "password", "remember": true }))
        .await;

    again.assert_ok().assert_cookie_missing("device");
    assert_eq!(count("user_devices").await?, 1);
    let tokens = tokens().await;
    assert_eq!(tokens.len(), 2);
    assert!(tokens[0].revoked_at.is_some(), "the old token is revoked");
    assert!(tokens[1].revoked_at.is_none());
    app.get("/whoami")
        .cookie("remember_web", remember_cookie(&first))
        .cookie("device", &device)
        .await
        .assert_see("guest");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_revoked_device_ends_its_remembered_login(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let login = remembered_login(&app, CHROME_ON_WINDOWS).await;
    let device = device_cookie(&login);

    assert!(laravel_device_sessions::revoke_device(&user, &device).await?);

    app.get("/whoami")
        .cookie("remember_web", remember_cookie(&login))
        .cookie("device", &device)
        .await
        .assert_see("guest");
    Ok(())
}

fn expiring() -> Application {
    common::changing(common::configure(), |config| {
        config.remember.lifetime = Some(60);
    })
    .create()
}

#[laravel::test(app = expiring)]
async fn an_expired_token_doesnt_log_in(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let login = remembered_login(&app, CHROME_ON_WINDOWS).await;
    assert!(tokens().await[0].expires_at.is_some());
    let remembered = |app: &Application| {
        app.get("/whoami")
            .cookie("remember_web", remember_cookie(&login))
            .cookie("device", device_cookie(&login))
    };

    remembered(&app).await.assert_see(&user.id.to_string());
    app.travel(61.minutes());
    remembered(&app).await.assert_see("guest");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn logging_out_rotates_only_the_current_device(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let first = remembered_login(&app, CHROME_ON_WINDOWS).await;
    let second = remembered_login(&app, "Mozilla/5.0 (Macintosh) Safari/605").await;

    app.post("/logout")
        .with_cookies_from(&first)
        .await
        .assert_ok()
        .assert_guest();

    app.get("/whoami")
        .cookie("remember_web", remember_cookie(&first))
        .cookie("device", device_cookie(&first))
        .await
        .assert_see("guest");
    app.get("/whoami")
        .cookie("remember_web", remember_cookie(&second))
        .cookie("device", device_cookie(&second))
        .await
        .assert_see(&user.id.to_string());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn changing_the_password_revokes_the_other_devices(app: Application) -> laravel::Result<()> {
    user("test@example.com").await?;
    let first = remembered_login(&app, CHROME_ON_WINDOWS).await;
    let second = remembered_login(&app, "Mozilla/5.0 (Macintosh) Safari/605").await;

    app.post("/password")
        .with_cookies_from(&first)
        .json(json!({ "password": "a-new-password" }))
        .await
        .assert_ok();

    let current = Key::parse(&device_cookie(&first), Default::default()).expect("an id");
    let other = Key::parse(&device_cookie(&second), Default::default()).expect("an id");
    assert!(
        UserDevice::find(&current)
            .await?
            .expect("current")
            .revoked_at
            .is_none()
    );
    assert!(
        UserDevice::find(&other)
            .await?
            .expect("other")
            .revoked_at
            .is_some()
    );
    Ok(())
}

fn keeping_other_devices() -> Application {
    common::changing(common::configure(), |config| {
        config.events.revoke_other_devices_on_other_device_logout = false;
    })
    .create()
}

#[laravel::test(app = keeping_other_devices)]
async fn the_password_revocation_can_be_turned_off(app: Application) -> laravel::Result<()> {
    user("test@example.com").await?;
    let first = remembered_login(&app, CHROME_ON_WINDOWS).await;
    remembered_login(&app, "Mozilla/5.0 (Macintosh) Safari/605").await;

    app.post("/password")
        .with_cookies_from(&first)
        .json(json!({ "password": "a-new-password" }))
        .await
        .assert_ok();

    let revoked = db::table("user_devices")
        .filter(col("revoked_at").is_not_null())
        .count()
        .await?;
    assert_eq!(revoked, 0);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_login_without_remember_creates_no_device(app: Application) -> laravel::Result<()> {
    user("test@example.com").await?;

    app.post("/login")
        .json(json!({ "email": "test@example.com", "password": "password" }))
        .await
        .assert_ok()
        .assert_cookie_missing("device")
        .assert_cookie_missing("remember_web");

    assert_eq!(count("user_devices").await?, 0);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn logging_out_without_remember_creates_no_device(app: Application) -> laravel::Result<()> {
    user("test@example.com").await?;
    let login = app
        .post("/login")
        .json(json!({ "email": "test@example.com", "password": "password" }))
        .await;

    app.post("/logout")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_guest()
        .assert_cookie_missing("device");

    assert_eq!(count("user_devices").await?, 0);
    assert_eq!(count("user_device_remember_tokens").await?, 0);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn logging_in_and_out_in_one_request_leaves_no_token(
    app: Application,
) -> laravel::Result<()> {
    user("test@example.com").await?;

    for (remember, devices) in [(false, 0), (true, 1)] {
        app.post("/login-and-out")
            .json(json!({ "email": "test@example.com", "password": "password", "remember": remember }))
            .await
            .assert_ok()
            .assert_guest();
        assert_eq!(count("user_devices").await?, devices);
    }

    assert!(
        tokens()
            .await
            .iter()
            .all(|token| token.revoked_at.is_some())
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn logging_in_while_logged_in_is_remembered(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let first = app
        .post("/login")
        .json(json!({ "email": "test@example.com", "password": "password" }))
        .await;

    let second = app
        .post("/login")
        .with_cookies_from(&first)
        .json(json!({ "email": "test@example.com", "password": "password", "remember": true }))
        .await;

    app.get("/whoami")
        .cookie("remember_web", remember_cookie(&second))
        .cookie("device", device_cookie(&second))
        .await
        .assert_see(&user.id.to_string());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_logout_ends_the_token_without_the_listener(app: Application) -> laravel::Result<()> {
    user("test@example.com").await?;
    let login = remembered_login(&app, CHROME_ON_WINDOWS).await;

    let _events = laravel::event::fake();
    app.post("/logout")
        .with_cookies_from(&login)
        .await
        .assert_ok();

    assert!(tokens().await[0].revoked_at.is_some());
    app.get("/whoami")
        .cookie("remember_web", remember_cookie(&login))
        .cookie("device", device_cookie(&login))
        .await
        .assert_see("guest");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_two_factor_challenge_and_the_login_share_one_device(
    app: Application,
) -> laravel::Result<()> {
    let user = user("test@example.com").await?;

    let challenge = app
        .post(format!("/challenge/{}", user.id))
        .header("user-agent", CHROME_ON_WINDOWS)
        .await;
    challenge.assert_ok();
    let device = device_cookie(&challenge);
    challenge.assert_see(&device);

    // The browser sends the cookie back with the login.
    let login = app
        .post("/login")
        .header("user-agent", CHROME_ON_WINDOWS)
        .with_cookies_from(&challenge)
        .json(json!({ "email": "test@example.com", "password": "password", "remember": true }))
        .await;

    login.assert_ok();
    assert_eq!(count("user_devices").await?, 1);
    assert_eq!(tokens().await[0].user_device_id.to_string(), device);
    Ok(())
}
