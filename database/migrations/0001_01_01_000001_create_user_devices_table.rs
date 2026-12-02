use laravel::db::AnyTransaction;

use crate::migration::{config, key_column, primary_key};

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let config = config();
    let tables = &config.tables;
    let user = config.columns.user_foreign_key.as_str();

    tx.schema()
        .create(&tables.devices, |table| {
            primary_key(table, config.keys.primary);
            key_column(table, user, config.keys.user);

            table.string("type");
            table.string("os_family").nullable();
            table.string("name");
            table.text("user_agent").nullable();
            table.string("ip_address").length(45).nullable();
            table.timestamp("last_used_at").nullable().index();
            table.timestamp("last_seen_at").nullable().index();
            table.timestamp("revoked_at").nullable().index();
            table.timestamps();

            table
                .foreign([user])
                .references(tables.users.as_str(), ["id"])
                .cascade_on_delete();

            // Fixed names, whatever the table is called, so the schema matches across settings.
            table
                .index([user, "type"])
                .name("user_devices_user_type_index");
            table.index([user]).name("user_devices_user_index");
            table
                .index(["os_family"])
                .name("user_devices_os_family_index");
        })
        .await
}
