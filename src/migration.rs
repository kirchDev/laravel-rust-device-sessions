//! Helpers the migrations in `database/migrations` share.

use laravel::db::schema::{Blueprint, ColumnDefinition};

use crate::config::{DeviceSessionsConfig, KeyType};

/// The package config, read when the migration runs, so table names, the user foreign key and key
/// types set in the application's config shape the schema.
pub(crate) fn config() -> DeviceSessionsConfig {
    crate::config::settings()
}

/// Add the `id` primary key in the column type `kind` stores.
pub(crate) fn primary_key(table: &mut Blueprint, kind: KeyType) {
    match kind {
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
}

/// Add a column holding a key of `kind`.
pub(crate) fn key_column<'t>(
    table: &'t mut Blueprint,
    name: &str,
    kind: KeyType,
) -> &'t mut ColumnDefinition {
    match kind {
        KeyType::Id => table.big_integer(name).unsigned(),
        KeyType::Uuid => table.uuid(name),
        KeyType::Ulid => table.ulid(name),
    }
}
