use laravel::db::AnyTransaction;

use crate::migration::{config, key_column, primary_key};

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let config = config();
    let tables = &config.tables;

    tx.schema()
        .create(&tables.remember_tokens, |table| {
            primary_key(table, config.keys.primary);
            key_column(table, "user_device_id", config.keys.primary);

            table.string("token_hash").index();
            table.timestamp("expires_at").nullable().index();
            table.timestamp("last_used_at").nullable();
            table.timestamp("revoked_at").nullable().index();
            table.timestamps();

            table
                .foreign(["user_device_id"])
                .references(tables.devices.as_str(), ["id"])
                .cascade_on_delete();

            table
                .index(["user_device_id"])
                .name("remember_tokens_device_index");
        })
        .await
}
