//! The provider and the listeners together with Laravel's own two-factor authentication, logouts
//! and API authentication.

mod common;

use common::{CHROME_ON_WINDOWS, User, count, user};
use laravel::auth::TwoFactorCredentials;
use laravel::db::{self, col};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_device_sessions::{DeviceRememberToken, Key, UserDevice};
use serde_json::{Value, json};

const SAFARI: &str = "Mozilla/5.0 (Macintosh) Safari/605";

async fn login(app: &Application, agent: &str) -> TestResponse {
    app.post("/login")
        .header("user-agent", agent)
        .json(json!({ "email": "test@example.com", "password": "password", "remember": true }))
        .await
}

fn cookie(response: &TestResponse, name: &str) -> String {
    response
        .cookie(name)
        .unwrap_or_else(|| panic!("no {name} cookie"))
}

fn token_of(remember: &str) -> String {
    serde_json::from_str::<Value>(remember).expect("json")["token"]
        .as_str()
        .expect("a token")
        .to_owned()
}

/// Who the browser is with nothing but its remember and device cookies, as after its session
/// ended.
async fn returning(app: &Application, uri: &str, remember: &str, device: &str) -> TestResponse {
    app.get(uri)
        .cookie("remember_web", remember)
        .cookie("device", device)
        .await
}

async fn device(id: &str) -> UserDevice {
    let id = Key::parse(id, Default::default()).expect("an id");
    UserDevice::find(&id)
        .await
        .expect("the query")
        .expect("the device")
}

async fn column_token(user: &User) -> laravel::Result<String> {
    let token: Option<String> = db::table("users")
        .filter(col("id").eq(user.id))
        .value("remember_token")
        .await?;
    Ok(token.unwrap_or_default())
}

async fn active_tokens() -> laravel::Result<Vec<DeviceRememberToken>> {
    db::table("user_device_remember_tokens")
        .filter(col("revoked_at").is_null())
        .order_by(col("id").asc())
        .get()
        .await
}

/// Turn two-factor authentication on in `browser` and return the response that did.
async fn turn_on(app: &Application, browser: &TestResponse) -> TestResponse {
    let setup = app.post("/two-factor").with_cookies_from(browser).await;
    setup.assert_ok();
    let on = app
        .post("/two-factor/confirm")
        .cookie("device", cookie(browser, "device"))
        .cookie("remember_web", cookie(browser, "remember_web"))
        .with_cookies_from(&setup)
        .json(json!({ "code": setup.two_factor_code() }))
        .await;
    on.assert_ok();
    on
}

#[laravel::test(app = common::create)]
async fn a_two_factor_login_binds_its_device_at_the_challenge(
    app: Application,
) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let credentials = TwoFactorCredentials::generate()?;
    let mut enrolled = user.clone();
    laravel::model::update!(enrolled {
        two_factor: &credentials
    })
    .await?;

    let challenge = login(&app, CHROME_ON_WINDOWS).await;
    challenge.assert_guest();
    let device = cookie(&challenge, "device");
    assert_eq!(count("user_device_remember_tokens").await?, 0);

    let completed = app
        .post("/two-factor-challenge")
        .header("user-agent", CHROME_ON_WINDOWS)
        .with_cookies_from(&challenge)
        .json(json!({ "code": credentials.current_code() }))
        .await;
    completed.assert_ok().assert_authenticated_as(&user);

    assert_eq!(count("user_devices").await?, 1);
    assert_eq!(active_tokens().await?[0].user_device_id.to_string(), device);
    returning(
        &app,
        "/whoami",
        &cookie(&completed, "remember_web"),
        &device,
    )
    .await
    .assert_see(&user.id.to_string());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn turning_two_factor_on_keeps_only_this_device(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let first = login(&app, CHROME_ON_WINDOWS).await;
    let second = login(&app, SAFARI).await;

    let on = turn_on(&app, &first).await;

    let kept = cookie(&first, "device");
    returning(&app, "/whoami", &cookie(&on, "remember_web"), &kept)
        .await
        .assert_see(&user.id.to_string());
    let other = cookie(&second, "device");
    returning(&app, "/whoami", &cookie(&second, "remember_web"), &other)
        .await
        .assert_see("guest");
    assert!(!device(&kept).await.is_revoked());
    assert!(device(&other).await.is_revoked());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn turning_two_factor_off_doesnt_revive_earlier_logins(
    app: Application,
) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let before = login(&app, CHROME_ON_WINDOWS).await;
    let on = turn_on(&app, &before).await;
    let device = cookie(&before, "device");

    let off = app
        .post("/two-factor/disable")
        .cookie("device", &device)
        .cookie("remember_web", cookie(&on, "remember_web"))
        .with_cookies_from(&on)
        .await;
    off.assert_ok();

    // Both the session and the remembered login this browser got go on working.
    for _ in 0..2 {
        app.get("/whoami")
            .with_cookies_from(&off)
            .cookie("device", &device)
            .await
            .assert_see(&user.id.to_string());
    }
    let remember = cookie(&off, "remember_web");
    returning(&app, "/whoami", &remember, &device)
        .await
        .assert_see(&user.id.to_string());

    // Everything from before two-factor authentication stays signed out.
    app.get("/whoami")
        .with_cookies_from(&before)
        .await
        .assert_see("guest");
    returning(&app, "/whoami", &cookie(&before, "remember_web"), &device)
        .await
        .assert_see("guest");

    // The row keeps what the fingerprint needs, and not the token of the browser.
    let column = column_token(&user).await?;
    assert_eq!(column.split_once(':').expect("a generation").0.len(), 20);
    assert_ne!(column, token_of(&remember));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_old_token_of_the_device_doesnt_pass_without_the_generation(
    app: Application,
) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let before = login(&app, CHROME_ON_WINDOWS).await;

    // The token row is still active, as when two-factor was turned on and off elsewhere.
    db::table("users")
        .filter(col("id").eq(user.id))
        .update(laravel::db::values! {
            remember_token: "abcdefghijklmnopqrst:the-rest-of-the-token"
        })
        .await?;

    returning(
        &app,
        "/whoami",
        &cookie(&before, "remember_web"),
        &cookie(&before, "device"),
    )
    .await
    .assert_see("guest");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn after_two_factor_each_login_still_gets_a_token_of_its_own(
    app: Application,
) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let column = "abcdefghijklmnopqrst:the-rest-of-the-token";
    db::table("users")
        .filter(col("id").eq(user.id))
        .update(laravel::db::values! { remember_token: column })
        .await?;

    let first = login(&app, CHROME_ON_WINDOWS).await;
    let second = login(&app, SAFARI).await;

    let tokens = [&first, &second].map(|login| token_of(&cookie(login, "remember_web")));
    assert_ne!(tokens[0], tokens[1]);
    for (login, token) in [&first, &second].into_iter().zip(&tokens) {
        assert!(token.starts_with("abcdefghijklmnopqrst:"));
        assert_eq!(token.len(), 60);
        assert_ne!(token, column);
        returning(
            &app,
            "/whoami",
            &cookie(login, "remember_web"),
            &cookie(login, "device"),
        )
        .await
        .assert_see(&user.id.to_string());
    }
    assert_eq!(column_token(&user).await?, column);
    assert_eq!(count("user_device_remember_tokens").await?, 2);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_user_logged_in_with_a_leftover_token_is_bound_too(
    app: Application,
) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    db::table("users")
        .filter(col("id").eq(user.id))
        .update(laravel::db::values! { remember_token: "left-from-before" })
        .await?;

    let login = app.post(format!("/login/{}", user.id)).await;

    login.assert_ok();
    assert_eq!(count("user_devices").await?, 1);
    returning(
        &app,
        "/whoami",
        &cookie(&login, "remember_web"),
        &cookie(&login, "device"),
    )
    .await
    .assert_see(&user.id.to_string());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn logging_out_other_devices_revokes_them(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let first = login(&app, CHROME_ON_WINDOWS).await;
    let second = login(&app, SAFARI).await;

    let only = app
        .post("/logout/others")
        .with_cookies_from(&first)
        .json(json!({ "password": "password" }))
        .await;

    only.assert_ok();
    let current = cookie(&first, "device");
    assert!(!device(&current).await.is_revoked());
    assert!(device(&cookie(&second, "device")).await.is_revoked());
    returning(&app, "/whoami", &cookie(&only, "remember_web"), &current)
        .await
        .assert_see(&user.id.to_string());
    // A copy of the cookie from before no longer logs in.
    returning(&app, "/whoami", &cookie(&first, "remember_web"), &current)
        .await
        .assert_see("guest");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_revoked_device_isnt_remembered_again(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let login = login(&app, CHROME_ON_WINDOWS).await;
    laravel_device_sessions::revoke_device(&user, &cookie(&login, "device")).await?;

    app.post("/logout/others")
        .with_cookies_from(&login)
        .json(json!({ "password": "password" }))
        .await
        .assert_ok()
        .assert_cookie_missing("remember_web");

    assert!(active_tokens().await?.is_empty());
    assert_eq!(count("user_devices").await?, 1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn logging_out_leaves_the_device_without_a_token(app: Application) -> laravel::Result<()> {
    user("test@example.com").await?;
    let login = login(&app, CHROME_ON_WINDOWS).await;

    app.post("/logout")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_guest();

    assert!(active_tokens().await?.is_empty());
    returning(
        &app,
        "/whoami",
        &cookie(&login, "remember_web"),
        &cookie(&login, "device"),
    )
    .await
    .assert_see("guest");
    assert!(!device(&cookie(&login, "device")).await.is_revoked());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn logging_out_the_current_device_ends_its_token(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let first = login(&app, CHROME_ON_WINDOWS).await;
    let second = login(&app, SAFARI).await;

    app.post("/logout/current")
        .with_cookies_from(&first)
        .await
        .assert_ok()
        .assert_guest();

    for (login, expected) in [(&first, "guest".to_owned()), (&second, user.id.to_string())] {
        returning(
            &app,
            "/whoami",
            &cookie(login, "remember_web"),
            &cookie(login, "device"),
        )
        .await
        .assert_see(&expected);
    }
    assert_eq!(active_tokens().await?.len(), 1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_single_page_app_is_remembered_on_api_routes(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let login = login(&app, CHROME_ON_WINDOWS).await;

    returning(
        &app,
        "/api/whoami",
        &cookie(&login, "remember_web"),
        &cookie(&login, "device"),
    )
    .await
    .assert_ok()
    .assert_see(&user.id.to_string());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_request_without_a_session_gets_no_device(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;

    app.get("/api/tracked")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_cookie_missing("device");

    assert_eq!(count("user_devices").await?, 0);
    Ok(())
}
