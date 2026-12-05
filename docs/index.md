---
title: 'laravel-rust-device-sessions documentation'
description: 'How device-bound sessions are put together in Laravel for Rust, and how an application builds on them.'
icon: 'lucide:book-open-text'
navigation: false
---

This crate binds Laravel for Rust's remember-me logins to the browser they were issued to, and keeps a row per device that an application can list, rename and revoke. These pages cover the parts a reader cannot recover from the source — how the pieces hand off to each other, what revoking does and does not end, and how to build on it.

## Sections

::page-cards
::

Everything else has a home that cannot go stale: installation, the wiring, the contract table and every setting with its environment variable are in the [README](https://github.com/kirchDev/laravel-rust-device-sessions#readme), the API reference is on [docs.rs](https://docs.rs/laravel-rust-device-sessions), and the development setup is in [CONTRIBUTING.md](https://github.com/kirchDev/laravel-rust-device-sessions/blob/main/CONTRIBUTING.md).
