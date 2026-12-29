use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("user_device_remember_tokens", |table| {
            table.drop_foreign(["user_device_id"]);
        })
        .await?;
    tx.schema()
        .alter("user_devices", |table| {
            table.drop_foreign(["user_id"]);
        })
        .await?;

    for sql in [
        "UPDATE users SET id = lower(id)",
        "UPDATE user_devices SET id = lower(id), user_id = lower(user_id)",
        "UPDATE user_device_remember_tokens SET id = lower(id), user_device_id = lower(user_device_id)",
    ] {
        tx.query(sql).statement().await?;
    }

    tx.schema()
        .alter("user_devices", |table| {
            table
                .foreign(["user_id"])
                .references("users", ["id"])
                .cascade_on_delete();
        })
        .await?;
    tx.schema()
        .alter("user_device_remember_tokens", |table| {
            table
                .foreign(["user_device_id"])
                .references("user_devices", ["id"])
                .cascade_on_delete();
        })
        .await
}
