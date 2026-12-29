<div align="center">

# 📱 laravel-rust-device-sessions

**Device-bound login sessions for [Laravel for Rust](https://docs.rs/laravel-rust) — per-device "remember me" tokens, a "where am I signed in" list, and revoke/rename, on the same schema as [laravel-device-sessions](https://github.com/kirchDev/laravel-device-sessions).**

[![Crates.io](https://img.shields.io/crates/v/laravel-rust-device-sessions.svg?style=flat-square&color=4f46e5)](https://crates.io/crates/laravel-rust-device-sessions)
[![Downloads](https://img.shields.io/crates/d/laravel-rust-device-sessions.svg?style=flat-square&color=4f46e5)](https://crates.io/crates/laravel-rust-device-sessions)
[![docs.rs](https://img.shields.io/docsrs/laravel-rust-device-sessions?style=flat-square)](https://docs.rs/laravel-rust-device-sessions)
[![Tests](https://img.shields.io/github/actions/workflow/status/kirchDev/laravel-rust-device-sessions/ci.yml?branch=main&style=flat-square&label=tests)](https://github.com/kirchDev/laravel-rust-device-sessions/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/crates/msrv/laravel-rust-device-sessions?style=flat-square&color=dea584)](https://crates.io/crates/laravel-rust-device-sessions)
[![License: MIT](https://img.shields.io/crates/l/laravel-rust-device-sessions.svg?style=flat-square&color=10b981)](LICENSE)

**Looking for Laravel or Laravel for Go?** → [laravel-device-sessions](https://github.com/kirchDev/laravel-device-sessions) · [laravel-go-device-sessions](https://github.com/kirchDev/laravel-go-device-sessions)

</div>

---

```rust
user.devices().await?; // every browser signed in, with masked IP, OS and last-seen — GitHub-style
```

That's it. Every remember-me login gets its own device row and token — without touching your login handlers.

## 📦 Installation

```bash
cargo add laravel-rust-device-sessions
```

The package brings no database driver of its own: it uses whichever one your application enables on `laravel-rust` (`database-sqlite`, `database-postgres` or `database-mysql`).

Let the package set the remember token on your user type:

```rust
use laravel::auth::RememberToken;
use laravel_device_sessions::RemembersDevices;

impl RemembersDevices for User {
    fn set_remember_token(&mut self, token: Option<RememberToken>) {
        self.remember_token = token;
    }
}
```

Then register the provider for that type, and wrap your session guard's user provider in `DeviceAwareUsers`:

```rust
use laravel::prelude::*;
use laravel_device_sessions::{DeviceAwareUsers, DeviceSessionsServiceProvider};

fn main() -> ExitCode {
    Application::configure()
        .with_providers(|providers| {
            providers.add(DeviceSessionsServiceProvider::<User>::new());
        })
        .with_auth(|auth, _| {
            auth.session::<DeviceAwareUsers<model::Users<User>>>();
        })
        .run()
}
```

The provider brings the config, the migrations, the `device-sessions:prune` command, the middleware that captures each browser request for the package, the listeners for the authentication events, and the default implementation of every contract. The migrations run with your own on the next `migrate`.

> [!IMPORTANT]
> Set table names, the user column and key types (`DeviceSessionsConfig::tables`, `columns`, `keys`) **before** you migrate — the migrations read the config when they run and bake it into the schema.

Then track the device on your authenticated routes:

```rust
use laravel::auth::Authenticate;
use laravel_device_sessions::TrackDevice;

route
    .middleware((Authenticate, TrackDevice::<User>::new()))
    .group(|route| { /* … */ });
```

## ✨ Features

- **🔐 Device-bound remember-me** — `DeviceAwareUsers` binds each remember token to a device row and the device cookie instead of the single `remember_token` column: one live token per device, rotated on every login, and a logout signs out only that device.
- **📋 "Where am I signed in"** — list active devices (OS, friendly name, masked IP, last-seen), revoke one, revoke all others, or rename — all as plain functions.
- **🕵️ Privacy-respecting** — IP masking on by default (IPv4 → /24, IPv6 → /48), swappable via the `IpMasker` contract.
- **🔌 Login-flow agnostic** — works under any login handler and with Laravel's own [two-factor authentication](https://laravel.com/rust/docs/two-factor-authentication); `bind_device` bridges a second step of your own.
- **🧩 Overridable everything** — name parsing, OS detection, cookie policy, IP masking and token hashing are contracts with sensible defaults.
- **🧰 Config-driven schema** — table names, the user column and key types (`Id` / `Uuid` / `Ulid`).
- **📡 Event-driven** — a `DeviceTouched` event lets you react without the package assuming your schema.
- **🔁 Shared database with laravel-device-sessions** — same tables, same migration names: a PHP and a Rust application can share one set of devices.

## 📱 Managing devices

The package ships **no routes** — every operation is a plain function you call from your own handlers, so the response shape stays yours:

```rust
use laravel_device_sessions::{list_devices, rename_device, revoke_device, revoke_other_devices};

let devices = list_devices(&user).await?;                           // active devices, last-seen first
revoke_device(&user, &device_id).await?;                            // revoke one (+ its tokens)
revoke_other_devices(&user, current_id.as_deref()).await?;          // keep only the current device
rename_device(&user, &device_id, "Work Laptop").await?;
```

`HasDeviceSessions` — implemented for every `Authenticatable` — gives `user.devices()`, `user.current_device_id()` and `user.current_device()`, so you can flag "this device" in the list. The [device list guide](docs/2.guides/1.build-a-device-list-page.md) puts it together.

## 🧩 Overridable contracts

Every host-facing behaviour is a contract bound to a default implementation in the container. Your application's services register after the package's, so registering your own replaces the default:

```rust
Application::configure().with_services(|app| {
    app.singleton_as(async |_| Ok(Arc::new(MyStrictIpMasker) as Arc<dyn laravel_device_sessions::IpMasker>));
})
```

<details>
<summary>All contracts and their defaults</summary>

| Contract              | Default                     | Controls                               |
| :-------------------- | :-------------------------- | :------------------------------------- |
| `DeviceResolver`      | `ResolveOrCreateUserDevice` | cookie → bootstrap-cache → create flow |
| `DeviceNameResolver`  | `DefaultDeviceNameResolver` | User-Agent → "Chrome on Windows"       |
| `OsFamilyDetector`    | `DefaultOsFamilyDetector`   | User-Agent → `DeviceOsFamily`          |
| `DeviceCookieFactory` | `DeviceCookieBuilder`       | device cookie name / TTL / SameSite    |
| `IpMasker`            | `DefaultIpMasker`           | IP minimisation (IPv4 /24, IPv6 /48)   |
| `RememberTokenHasher` | `Sha256RememberTokenHasher` | at-rest token hashing                  |

</details>

## 📡 Events, password changes and two-factor

`touch_device_last_seen` — which `TrackDevice` calls — fires `DeviceTouched` on a real (throttled) touch. Listen instead of patching the package, e.g. to stamp your own user column:

```rust
use laravel::event::{Event, listener};
use laravel_device_sessions::DeviceTouched;

#[listener]
pub async fn stamp_user(event: Event<DeviceTouched>) -> laravel::Result<()> {
    // e.g. stamp users.last_seen_at for event.user_id; event.device is the device touched
    Ok(())
}
```

- **Signing out other devices** — `Auth::logout_other_devices`, `Auth::update_password` and turning two-factor authentication on or off end the user's other sessions, so they revoke the other devices too, keeping the current one. On by default; turn it off with `DEVICE_SESSIONS_EVENTS_REVOKE_OTHER_DEVICES_ON_OTHER_DEVICE_LOGOUT=false`.
- **Signing out this device** — `Auth::logout` and `Auth::logout_current_device` both end the current device's remember token and no other.
- **Two-factor** — Laravel's own challenge binds the device by itself. With a second step of your own, call `bind_device(&user)` in the handler that shows it, so the remember-me login that completes afterwards finds the same device. See [the guide](docs/2.guides/2.bridge-a-two-factor-flow.md).
- **API routes** — a single-page app on `stateful_api` stays remembered. Requests with a personal access token come from no browser, so `TrackDevice` lets them pass without a device.

## 🧹 Pruning revoked devices

Revoked devices are kept (audit/undo window), then pruned. The command ships **unscheduled** — wire it into your scheduler:

```rust
Application::configure().with_schedule(|schedule, _| {
    schedule.command("device-sessions:prune").daily_at("03:10");
});
```

```bash
cargo run -- device-sessions:prune            # retention from prune.retention_days (180)
cargo run -- device-sessions:prune --days=90
```

## 🔁 Sharing a database with laravel-device-sessions

The migrations carry the same names, tables, columns and indexes as [laravel-device-sessions](https://github.com/kirchDev/laravel-device-sessions)'s for the same settings, and tokens are hashed the same way, so either application can migrate first and a device revoked in one is revoked in the other. The [guide](docs/2.guides/3.share-a-database-with-laravel-device-sessions.md) lists the settings to align.

<details>
<summary>Where the Rust port differs from the PHP package</summary>

| PHP package                                                  | This crate                                                                                     |
| :----------------------------------------------------------- | :--------------------------------------------------------------------------------------------- |
| `device-aware-eloquent` auth provider driver                 | `DeviceAwareUsers<P>` wraps the user provider you already use.                                 |
| Swappable Eloquent models (`models.*`)                       | `UserDevice` and `DeviceRememberToken` are plain structs over the configured tables.          |
| `current_device_id` request attribute                        | `user.current_device_id()` / `DeviceRequest::current()`, kept per request by the provider.     |
| `OtherDeviceLogout` listener                                 | The same for `OtherDevicesLoggedOut`, and for turning two-factor authentication on or off.     |
| Fortify two-factor listener, auto-wired                      | The same for Laravel for Rust's built-in two-factor challenge.                                 |
| `DeviceTouched` carries the user model                       | `DeviceTouched` carries the user's key (`user_id`) and the device.                            |
| `remember_token` column set to `NULL`                        | Cleared to an empty string, which both packages read as "no token" — unless it holds the marker Laravel for Rust writes when two-factor authentication is turned off. |
| Config file without environment variables                    | Every setting also reads a `DEVICE_SESSIONS_*` variable.                                       |

</details>

## 🚨 Errors and boot checks

The package's own errors are a `DeviceSessionsError` with an HTTP status attached: a user type whose id is neither an integer nor text, and an unusable setting, both answer **500**. The provider checks the configured table and column names and the cookie name when the application boots, so a setting the migrations, the queries or the browser couldn't use stops the deploy instead of failing the first request.

## ⚙️ Configuration

Every setting reads an environment variable, named after its path:

| Setting                     | Env                                                                    | Default                       |
| :-------------------------- | :--------------------------------------------------------------------- | :---------------------------- |
| `tables.users`              | `DEVICE_SESSIONS_TABLE_USERS`                                          | `users`                       |
| `tables.devices`            | `DEVICE_SESSIONS_TABLE_DEVICES`                                        | `user_devices`                |
| `tables.remember_tokens`    | `DEVICE_SESSIONS_TABLE_REMEMBER_TOKENS`                                | `user_device_remember_tokens` |
| `columns.user_foreign_key`  | `DEVICE_SESSIONS_COLUMN_USER_FOREIGN_KEY`                              | `user_id`                     |
| `keys.primary` / `keys.user` | `DEVICE_SESSIONS_PRIMARY_KEY_TYPE` / `DEVICE_SESSIONS_USER_KEY_TYPE`  | `id` / `id`                   |
| `cookie.*`                  | `DEVICE_SESSIONS_COOKIE_{NAME,LIFETIME,PATH,SAME_SITE,SECURE,HTTP_ONLY}` | `device`, 525600 min, `/`, `lax`, from the session, `true` |
| `cache.*`                   | `DEVICE_SESSIONS_CACHE_{STORE,KEY_PREFIX,BOOTSTRAP_TTL,LAST_SEEN_THROTTLE}` | default store, `device_sessions`, 60 s, 60 s |
| `remember.lifetime`         | `DEVICE_SESSIONS_REMEMBER_LIFETIME`                                    | none — tokens never expire    |
| `events.*`                  | `DEVICE_SESSIONS_EVENTS_ENABLED`, `DEVICE_SESSIONS_EVENTS_REVOKE_OTHER_DEVICES_ON_OTHER_DEVICE_LOGOUT` | `true`, `true` |
| `prune.retention_days`      | `DEVICE_SESSIONS_PRUNE_RETENTION_DAYS`                                 | `180`                         |

Change any of them in your config callback:

```rust
Application::configure().with_config(|config, _| {
    let sessions = config.section_mut::<laravel_device_sessions::DeviceSessionsConfig>();
    sessions.remember.lifetime = Some(60 * 24 * 30);
});
```

## 🤝 Contributing

PRs welcome — branch off and target `dev`. Conventional Commits required (enforced via commitlint); husky lints and formats on `git commit`. `cargo test` runs the suite on in-memory SQLite, each test on its own `#[laravel::test]` application — no host app required. Setup and the full set of checks: [CONTRIBUTING.md](CONTRIBUTING.md).

> [!TIP]
> Run `pnpm check:fix` (meta tooling) and `cargo fmt --all` before pushing — CI will catch what husky missed.

## 🛣️ Versioning

[Semantic Versioning](https://semver.org/) via [bumpthis](https://github.com/kirchDev/bumpthis) — see [CHANGELOG.md](CHANGELOG.md). The `laravel-rust` crate is pre-1.0 as well, so a minor release of this crate may follow a breaking minor release of `laravel-rust`.

Coming from 0.1? The [upgrade guide](docs/2.guides/4.upgrade-to-0-2.md) lists the code changes and the migration for ULID keys.

## 📄 License

[MIT](LICENSE) © [Titus Kirch](https://github.com/TitusKirch/) / [IT-Dienstleistungen Titus Kirch](https://kirch.dev)
