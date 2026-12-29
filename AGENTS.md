# laravel-rust-device-sessions

A Rust **library crate**, not an app: device-bound login sessions for [Laravel for Rust](https://docs.rs/laravel-rust) — per-device remember-me tokens, a device list, revoke/rename, last-seen tracking. Imported as `laravel_device_sessions`. It follows Laravel for Rust's package guide (https://laravel.com/rust/docs/packages). There is no host app: each test boots its own application from `tests/common/mod.rs` (`for_testing`, `#[laravel::test(app = …)]`) on in-memory SQLite, with a test-only users table from `tests/migrations`.

## Commands

- `cargo test`, `cargo fmt --all` (`--check` in CI), `cargo clippy --all-features --all-targets -- -D warnings`, `cargo deny check`.
- `pnpm check` / `check:fix` — oxlint + oxfmt over JS, JSON, YAML and Markdown, the TypeScript typecheck, and the permission-policy parity check.
- The full local check is `pnpm check && cargo fmt --all --check && cargo clippy --all-features --all-targets -- -D warnings && cargo test && cargo deny check`.
- Conventional Commits, enforced by commitlint. Never `--no-verify` unless asked. bumpthis cuts releases on `main`, and the release publishes to crates.io.

## Architecture

- `src/provider.rs` wires everything: the `DeviceSessionsConfig` section, the migrations, `device-sessions:prune`, the `CaptureDeviceRequest` middleware (`web` and `api` groups), the contract singletons, the event listeners and the boot checks. It is generic over the user type, because the framework's auth events are.
- `src/listeners.rs` holds those listeners: revoking the other devices, ending the current device's token, binding the device at a two-factor challenge, and binding a token the guard reused without asking the provider.
- The session guard asks the user provider for users without the request. `CaptureDeviceRequest` therefore keeps each request's cookies, user agent, address and session in a tokio task-local `DeviceRequest` (`src/request.rs`), and attaches the cookies queued meanwhile to the response.
- `DeviceAwareUsers<P>` (`src/users.rs`) wraps the application's user provider. `update_remember_token` binds the guard's token to a device row; `find` hands the guard the cookie's token only when the device cookie names an active device holding that token's hash — the guard's own comparison then lets the login through. It sets the token through `RemembersDevices`, which the application implements for its user type; the framework's own derive has no setter.
- Table names, the user column and key types come from `DeviceSessionsConfig` at run time — in the queries and in the migrations (`database/migrations/*.rs`, helpers in `src/migration.rs`). That is why `UserDevice` and `DeviceRememberToken` are plain structs over `db::table`, not `#[model]`s, whose table is fixed at compile time.
- `Key` binds per `KeyType` (`Key::bind`); `Key::parse` rejects text that isn't a key of the configured type, so a malformed cookie never reaches a typed column.

## Things that are easy to get wrong

- The users table's `remember_token` column holds no login under `DeviceAwareUsers`, and the guard reuses a token the user already carries. `find`, `find_for_login` and `find_by_email` clear a leftover value; a new path that loads users must too.
- One value in that column must survive: `<20 characters>:<rest>`, which the framework writes when two-factor authentication is turned off. The part before the colon is in every session's fingerprint. Clearing it signs the user out and revives sessions from before two-factor. Device tokens of such a user must carry the same generation.
- `UserProvider` methods with a default (`find_by_email`, `update_two_factor`, `mark_email_as_verified`) must be forwarded to the inner provider; the compiler doesn't notice a missing one. Check for new ones on every `laravel-rust` upgrade.
- The guard calls `update_remember_token` for a logout too, with nothing to tell it from a login. `DeviceRequest::session_kept_its_id` does: the guard renews the session's ID before it stores a login's token and after it stores a logout's. Check that order on every `laravel-rust` upgrade. A login taken for a logout would leave its remember cookie unbound.
- `update_remember_token` with an empty token, or outside a `DeviceRequest`, does nothing — never write the users column from it.
- Revoking a device revokes its remember tokens as well; every revoke path goes through `DeviceRememberToken::revoke_for`.
- The migrations keep laravel-device-sessions' file names (`0001_01_01_<sequence>_<name>.rs`) and index names, and produce its schema for the same settings, so a shared database counts them as run. Don't rename them; a new migration takes the next sequence number.
- Tokens are stored as the `RememberTokenHasher` hash (SHA-256 hex by default), never in plain text.
- The crate depends on `laravel-rust` with `database` only; the application picks the driver. A plain `cargo build` therefore fails: tests and Clippy with `--all-targets` get SQLite from the dev-dependency, while `cargo doc`, docs.rs and publishing pass `--features laravel-rust/database-sqlite`.
- `build.rs` makes Cargo watch `database/migrations`; `migrations!` embeds the directory at compile time and would miss a new file otherwise.
- Errors the package returns are `DeviceSessionsError` variants with a `#[status]`; don't return a bare `anyhow` error.
- `#[laravel::auth::page]` handlers are discovered per crate, so `common::configure` calls `discover` for each test binary. Only `tests/app.rs` is discovered without it, because its crate is called `app`.
- A test that changes the package config uses `common::changing`; a test that needs booting to fail uses `common::unmigrated()`, because `refresh_database` migrates during boot.
- Console output from `Console::info` goes to stderr; assert it with `assert_error_output_contains`.
- Environment variables are named `DEVICE_SESSIONS_<SECTION>_<KEY>` after the config path, matching the Go port; keep new ones in that scheme.
- Code comments explain the why on their own terms — don't justify code by pointing at the PHP package.
