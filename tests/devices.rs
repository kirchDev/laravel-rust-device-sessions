mod common;

use common::{browser, count, device, fresh, set_device, user};
use laravel::event;
use laravel::testing::prelude::*;
use laravel_device_sessions::{
    DeviceOsFamily, DeviceRequest, DeviceResolver, DeviceTouched, HasDeviceSessions, Key,
    list_devices, rename_device, revoke_device, revoke_other_devices, touch_device_last_seen,
};

async fn resolve(
    user: &common::User,
    request: &DeviceRequest,
) -> laravel::Result<laravel_device_sessions::UserDevice> {
    laravel::resolve::<dyn DeviceResolver>()
        .await?
        .resolve_or_create(&Key::from(user.id), request)
        .await
}

#[laravel::test(app = common::create)]
async fn a_new_device_gets_a_parsed_name_os_family_and_masked_ip(
    _app: Application,
) -> laravel::Result<()> {
    let user = user("test@example.com").await?;

    let device = resolve(&user, &browser(&[])).await?;

    assert_eq!(device.name, "Chrome on Windows");
    assert_eq!(device.os_family, Some(DeviceOsFamily::Windows));
    assert_eq!(device.ip_address.as_deref(), Some("203.0.113.0"));
    assert_eq!(device.user_id, Key::from(user.id));
    assert_eq!(
        fresh(&device).await.ip_address.as_deref(),
        Some("203.0.113.0")
    );
    assert_eq!(count("user_devices").await?, 1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_device_cookie_reuses_its_device(_app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let existing = resolve(&user, &browser(&[])).await?;

    let again = resolve(&user, &browser(&[("device", &existing.id.to_string())])).await?;

    assert_eq!(again.id, existing.id);
    assert_eq!(count("user_devices").await?, 1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_session_bootstrap_cache_bridges_the_gap_before_the_cookie(
    _app: Application,
) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let session = || {
        DeviceRequest::builder()
            .user_agent(common::CHROME_ON_WINDOWS)
            .session_id("session-1")
            .build()
    };

    let created = resolve(&user, &session()).await?;
    // No device cookie on the follow-up, but the same session.
    let resolved = resolve(&user, &session()).await?;

    assert_eq!(resolved.id, created.id);
    assert_eq!(count("user_devices").await?, 1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn another_users_device_is_never_reused(_app: Application) -> laravel::Result<()> {
    let owner = user("owner@example.com").await?;
    let other = common::user("other@example.com").await?;
    let device = resolve(&owner, &browser(&[])).await?;

    let resolved = resolve(&other, &browser(&[("device", &device.id.to_string())])).await?;

    assert_ne!(resolved.id, device.id);
    assert_eq!(count("user_devices").await?, 2);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_revoked_or_malformed_cookie_creates_a_new_device(
    _app: Application,
) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let revoked = device(&user, "Revoked").await?;
    set_device(&revoked, "revoked_at", laravel::now().timestamp()).await?;

    let replacement = resolve(&user, &browser(&[("device", &revoked.id.to_string())])).await?;
    let from_garbage = resolve(&user, &browser(&[("device", "not-a-key")])).await?;

    assert_ne!(replacement.id, revoked.id);
    assert_ne!(from_garbage.id, revoked.id);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn revoking_a_device_revokes_its_tokens(_app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let device = device(&user, "Device").await?;

    assert!(revoke_device(&user, &device.id.to_string()).await?);

    assert!(fresh(&device).await.revoked_at.is_some());
    assert!(
        device
            .remember_tokens()
            .await?
            .iter()
            .all(|token| token.revoked_at.is_some())
    );
    assert!(
        !revoke_device(&user, &device.id.to_string()).await?,
        "already revoked"
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn another_users_device_cant_be_revoked(_app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let other = common::user("other@example.com").await?;
    let device = device(&other, "Theirs").await?;

    assert!(!revoke_device(&user, &device.id.to_string()).await?);
    assert!(!revoke_device(&user, "not-a-key").await?);
    assert!(fresh(&device).await.revoked_at.is_none());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn revoking_the_others_keeps_the_current_device(_app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let current = device(&user, "Current").await?;
    let a = device(&user, "A").await?;
    let b = device(&user, "B").await?;

    revoke_other_devices(&user, Some(&current.id.to_string())).await?;

    assert!(fresh(&current).await.revoked_at.is_none());
    assert!(fresh(&a).await.revoked_at.is_some());
    assert!(fresh(&b).await.revoked_at.is_some());
    assert!(
        a.remember_tokens()
            .await?
            .iter()
            .all(|token| token.revoked_at.is_some())
    );
    assert!(
        current
            .remember_tokens()
            .await?
            .iter()
            .all(|token| token.revoked_at.is_none())
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn revoking_the_others_without_a_current_device_does_nothing(
    _app: Application,
) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let device = device(&user, "A").await?;

    revoke_other_devices(&user, None).await?;
    revoke_other_devices(&user, Some("  ")).await?;

    assert!(fresh(&device).await.revoked_at.is_none());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_list_holds_active_devices_most_recently_seen_first(
    app: Application,
) -> laravel::Result<()> {
    app.freeze_second();
    let user = user("test@example.com").await?;
    let old = device(&user, "Old").await?;
    let recent = device(&user, "Recent").await?;
    let revoked = device(&user, "Revoked").await?;
    let now = laravel::now();
    set_device(&old, "last_seen_at", now.checked_sub(1.day())?.timestamp()).await?;
    set_device(&recent, "last_seen_at", now.timestamp()).await?;
    set_device(&revoked, "revoked_at", now.timestamp()).await?;

    let devices = list_devices(&user).await?;

    let names: Vec<&str> = devices.iter().map(|device| device.name.as_str()).collect();
    assert_eq!(names, ["Recent", "Old"]);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_active_device_is_renamed_trimmed(_app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let device = device(&user, "Original").await?;

    let renamed = rename_device(&user, &device.id.to_string(), "  Work Laptop  ").await?;

    assert_eq!(
        renamed.map(|device| device.name).as_deref(),
        Some("Work Laptop")
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_revoked_or_foreign_device_isnt_renamed(_app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let other = common::user("other@example.com").await?;
    let revoked = device(&user, "Original").await?;
    set_device(&revoked, "revoked_at", laravel::now().timestamp()).await?;
    let theirs = device(&other, "Theirs").await?;

    assert!(
        rename_device(&user, &revoked.id.to_string(), "New")
            .await?
            .is_none()
    );
    assert!(
        rename_device(&user, &theirs.id.to_string(), "New")
            .await?
            .is_none()
    );
    assert_eq!(fresh(&theirs).await.name, "Theirs");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_touch_writes_both_times_and_fires_device_touched(
    _app: Application,
) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let device = resolve(&user, &browser(&[])).await?;
    let events = event::fake().only::<DeviceTouched>();

    touch_device_last_seen(&user, &device).await?;

    let device = fresh(&device).await;
    assert!(device.last_seen_at.is_some());
    assert!(device.last_used_at.is_some());
    events.assert_dispatched_where::<DeviceTouched>(|event| {
        event.user_id == Key::from(user.id) && event.device.id == device.id
    });
    Ok(())
}

#[laravel::test(app = common::create)]
async fn touches_within_the_window_are_throttled(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let device = resolve(&user, &browser(&[])).await?;
    let events = event::fake().only::<DeviceTouched>();

    touch_device_last_seen(&user, &device).await?;
    touch_device_last_seen(&user, &device).await?;
    events.assert_dispatched_times::<DeviceTouched>(1);

    app.travel(61.seconds());
    touch_device_last_seen(&user, &device).await?;
    events.assert_dispatched_times::<DeviceTouched>(2);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_user_lists_every_device_it_owns(_app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let a = device(&user, "A").await?;
    let b = device(&user, "B").await?;
    set_device(&b, "revoked_at", laravel::now().timestamp()).await?;
    device(&common::user("other@example.com").await?, "C").await?;

    let ids: Vec<Key> = user
        .devices()
        .await?
        .into_iter()
        .map(|device| device.id)
        .collect();

    assert_eq!(ids, [a.id, b.id]);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_current_device_falls_back_to_the_cookie(_app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let device = device(&user, "Mine").await?;
    let id = device.id.to_string();

    let (current_id, current) = browser(&[("device", &id)])
        .scope(async { (user.current_device_id(), user.current_device().await) })
        .await;

    assert_eq!(current_id.as_deref(), Some(id.as_str()));
    assert_eq!(current?.map(|device| device.id), Some(device.id));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn no_current_device_without_a_request_or_cookie(_app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    device(&user, "Mine").await?;

    assert_eq!(user.current_device_id(), None);
    assert_eq!(user.current_device().await?, None);
    let (current_id, current) = browser(&[])
        .scope(async { (user.current_device_id(), user.current_device().await) })
        .await;
    assert_eq!(current_id, None);
    assert_eq!(current?, None);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn pruning_deletes_devices_revoked_beyond_the_retention(
    app: Application,
) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let old = device(&user, "Old").await?;
    let recent = device(&user, "Recent").await?;
    device(&user, "Active").await?;
    let now = laravel::now();
    set_device(&old, "revoked_at", now.checked_sub(200.days())?.timestamp()).await?;
    set_device(
        &recent,
        "revoked_at",
        now.checked_sub(10.days())?.timestamp(),
    )
    .await?;

    app.command("device-sessions:prune")
        .await
        .assert_successful()
        .assert_error_output_contains("Pruned 1 revoked devices older than 180 days.");

    assert_eq!(count("user_devices").await?, 2);
    assert!(
        laravel_device_sessions::UserDevice::find(&old.id)
            .await?
            .is_none()
    );
    assert!(
        laravel_device_sessions::UserDevice::find(&recent.id)
            .await?
            .is_some()
    );
    assert_eq!(
        count("user_device_remember_tokens").await?,
        2,
        "the old device's token goes too"
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_days_option_overrides_the_retention(app: Application) -> laravel::Result<()> {
    let user = user("test@example.com").await?;
    let recent = device(&user, "Recent").await?;
    set_device(
        &recent,
        "revoked_at",
        laravel::now().checked_sub(10.days())?.timestamp(),
    )
    .await?;

    app.command("device-sessions:prune --days=5")
        .await
        .assert_successful();

    assert!(
        laravel_device_sessions::UserDevice::find(&recent.id)
            .await?
            .is_none()
    );
    Ok(())
}
