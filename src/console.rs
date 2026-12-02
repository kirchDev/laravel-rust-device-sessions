use laravel::console::{Console, clap, command};
use laravel::db::{Value, col};
use laravel::time::ToSpan;

use crate::config::settings;
use crate::key::Key;
use crate::models::now;

/// How many devices one delete removes, so pruning a large backlog never holds one huge
/// statement.
const CHUNK: u64 = 1000;

/// A hundred years.
const MAX_DAYS: i64 = 36_525;

/// Delete user devices revoked longer than the retention window, with their remember tokens.
#[derive(clap::Parser)]
#[command(name = "device-sessions:prune")]
pub struct PruneRevokedUserDevices {
    /// Retention period in days for revoked devices. Defaults to
    /// `DeviceSessionsConfig::prune.retention_days`.
    #[arg(long)]
    days: Option<i64>,
}

#[command]
impl PruneRevokedUserDevices {
    async fn handle(self, console: &mut Console) -> laravel::Result<()> {
        let config = settings();
        let days = self
            .days
            .unwrap_or_else(|| i64::try_from(config.prune.retention_days).unwrap_or(i64::MAX))
            .max(1);
        // A timestamp spans about ten thousand years; a longer window prunes nothing either way.
        let cutoff = now()
            .checked_sub((days.min(MAX_DAYS) * 24).hours())
            .map_err(|error| laravel::Error::msg(error.to_string()))?;

        let mut deleted = 0;
        loop {
            let ids: Vec<Key> = laravel::db::table(config.tables.devices.as_str())
                .filter(col("revoked_at").is_not_null())
                .filter(col("revoked_at").le(cutoff))
                .order_by(col("id").asc())
                .limit(CHUNK)
                .pluck("id")
                .await?;
            if ids.is_empty() {
                break;
            }
            let bound: Vec<Value<'static>> =
                ids.iter().map(|id| id.bind(config.keys.primary)).collect();

            // The foreign key cascades, but only where the connection enforces foreign keys.
            laravel::db::table(config.tables.remember_tokens.as_str())
                .filter(col("user_device_id").is_in(bound.clone()))
                .delete()
                .await?;
            deleted += laravel::db::table(config.tables.devices.as_str())
                .filter(col("id").is_in(bound))
                .delete()
                .await?;

            if (ids.len() as u64) < CHUNK {
                break;
            }
        }

        console.info(format!(
            "Pruned {deleted} revoked devices older than {days} days."
        ));
        Ok(())
    }
}
