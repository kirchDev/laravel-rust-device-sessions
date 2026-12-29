//! Device-bound login sessions for [Laravel for Rust](https://docs.rs/laravel-rust): per-device
//! remember-me tokens, a "where am I signed in" device list, and revoke/rename.
//!
//! The schema matches
//! [`kirchdev/laravel-device-sessions`](https://github.com/kirchDev/laravel-device-sessions), so a
//! PHP and a Rust application can share one database.

mod actions;
mod config;
mod console;
pub mod contracts;
mod error;
mod has_devices;
mod key;
mod listeners;
mod migration;
mod models;
mod provider;
mod request;
mod resolver;
mod track;
mod users;

pub use actions::{
    DeviceTouched, list_devices, rename_device, revoke_device, revoke_other_devices,
    touch_device_last_seen,
};
pub use config::{
    CacheConfig, Columns, CookieConfig, DeviceSessionsConfig, EventsConfig, KeyType, Keys,
    PruneConfig, RememberConfig, Tables,
};
pub use console::PruneRevokedUserDevices;
pub use contracts::{
    DeviceCookieFactory, DeviceNameResolver, DeviceResolver, IpMasker, OsFamilyDetector,
    RememberTokenHasher,
};
pub use error::DeviceSessionsError;
pub use has_devices::HasDeviceSessions;
pub use key::Key;
pub use models::{DeviceOsFamily, DeviceRememberToken, DeviceType, UserDevice};
pub use provider::DeviceSessionsServiceProvider;
pub use request::{CaptureDeviceRequest, DeviceRequest, DeviceRequestBuilder};
pub use resolver::ResolveOrCreateUserDevice;
pub use track::{TrackDevice, bind_device};
pub use users::{DeviceAwareUsers, RemembersDevices};
