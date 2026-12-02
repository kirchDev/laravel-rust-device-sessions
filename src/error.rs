use laravel::errors::Status;

/// The errors the package's own operations return, each with its HTTP status.
#[derive(Debug, thiserror::Error, Status)]
pub enum DeviceSessionsError {
    /// The user type reports an id that is neither an integer nor text, so no device row can
    /// reference it. A bug in the application's `Authenticatable` implementation.
    #[error("Device sessions need an integer or text user id, but the user's id is {0}.")]
    #[status(500)]
    UnsupportedUserId(String),

    /// A setting in [`DeviceSessionsConfig`](crate::DeviceSessionsConfig) can't be used. Found at
    /// boot.
    #[error("DeviceSessionsConfig::{setting} is invalid: {reason}")]
    #[status(500)]
    InvalidConfig {
        setting: &'static str,
        reason: String,
    },
}
