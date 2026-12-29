use laravel::db::Transaction;
use laravel_device_sessions::{DeviceSessionsConfig, KeyType};

/// The host application's users table, keyed like the package's user key type, with the stock
/// `remember_token` column the package stops using.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    let keys = laravel::config().section::<DeviceSessionsConfig>().keys;

    tx.schema()
        .create("users", |table| {
            match keys.user {
                KeyType::Id => {
                    table.id();
                }
                KeyType::Uuid => {
                    table.uuid("id").primary();
                }
                KeyType::Ulid => {
                    table.ulid("id").primary();
                }
            }
            table.string("name");
            table.string("email");
            table.string("password").nullable();
            table.remember_token();
            table.text("two_factor").nullable();
            table.timestamps();
        })
        .await
}
