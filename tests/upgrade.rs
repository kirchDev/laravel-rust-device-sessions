//! The migration in the upgrade guide, run on rows as 0.1 stored them.

mod common;
#[path = "upgrade/lowercase_ulids.rs"]
mod lowercase_ulids;

use common::{UlidUser, count, statement};
use laravel::db::{self, col};
use laravel::str::Ulid;
use laravel_device_sessions::{list_devices, revoke_device};

#[test]
fn the_guide_shows_the_tested_migration() {
    let guide = include_str!("../docs/2.guides/4.upgrade-to-0-2.md");
    assert!(guide.contains(include_str!("upgrade/lowercase_ulids.rs")));
}

#[laravel::test(app = common::with_ulid_keys)]
async fn the_guides_migration_brings_uppercase_ulids_back() -> laravel::Result<()> {
    let [user, device, token] = std::array::from_fn(|_| laravel::str::ulid().to_string());
    let [stored_user, stored_device, stored_token] =
        [&user, &device, &token].map(|id| id.to_uppercase());
    for sql in [
        format!(
            "INSERT INTO users (id, name, email, password) VALUES ('{stored_user}', 'Test', 'test', '')"
        ),
        format!(
            "INSERT INTO user_devices (id, user_id, type, name) \
             VALUES ('{stored_device}', '{stored_user}', 'web', 'Chrome on Windows')"
        ),
        format!(
            "INSERT INTO user_device_remember_tokens (id, user_device_id, token_hash) \
             VALUES ('{stored_token}', '{stored_device}', 'hash')"
        ),
    ] {
        statement(sql).await?;
    }

    db::default_connection()?
        .transaction(async |tx| lowercase_ulids::migrate(tx).await)
        .await?;

    let user = UlidUser::find(user.parse::<Ulid>().expect("a ULID"))
        .await?
        .expect("the user is found again");
    let devices = list_devices(&user).await?;
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].id.to_string(), device);
    assert!(revoke_device(&user, &stored_device).await?);
    let revoked = db::table("user_device_remember_tokens")
        .filter(col("revoked_at").is_not_null())
        .count()
        .await?;
    assert_eq!(revoked, 1, "the token still belongs to its device");

    // The foreign keys are back.
    db::table("users").delete().await?;
    assert_eq!(count("user_devices").await?, 0);
    assert_eq!(count("user_device_remember_tokens").await?, 0);
    Ok(())
}
