//! The default implementations of the contracts, which need no application.

use laravel_device_sessions::contracts::{
    DefaultDeviceNameResolver, DefaultIpMasker, DefaultOsFamilyDetector, Sha256RememberTokenHasher,
};
use laravel_device_sessions::{
    DeviceNameResolver, DeviceOsFamily, IpMasker, OsFamilyDetector, RememberTokenHasher,
};

#[test]
fn ipv4_is_masked_to_its_24() {
    assert_eq!(
        DefaultIpMasker.mask(Some("203.0.113.55")).as_deref(),
        Some("203.0.113.0")
    );
}

#[test]
fn ipv6_is_masked_to_its_48() {
    assert_eq!(
        DefaultIpMasker
            .mask(Some("2001:db8:1234:5678:9abc:def0:1234:5678"))
            .as_deref(),
        Some("2001:db8:1234::")
    );
}

#[test]
fn empty_or_invalid_addresses_mask_to_nothing() {
    assert_eq!(DefaultIpMasker.mask(None), None);
    assert_eq!(DefaultIpMasker.mask(Some("")), None);
    assert_eq!(DefaultIpMasker.mask(Some("not-an-ip")), None);
}

#[test]
fn device_names_come_from_the_user_agent() {
    let names = DefaultDeviceNameResolver;
    assert_eq!(
        names.resolve(Some("Mozilla/5.0 (Windows NT 10.0) Chrome/120.0")),
        "Chrome on Windows"
    );
    assert_eq!(
        names.resolve(Some("Mozilla/5.0 (Macintosh) Safari/605")),
        "Safari on macOS"
    );
    assert_eq!(names.resolve(None), "Unknown device");
    assert_eq!(names.resolve(Some("  ")), "Unknown device");
}

#[test]
fn every_browser_and_platform_is_named() {
    let names = DefaultDeviceNameResolver;
    assert_eq!(
        names.resolve(Some("Mozilla/5.0 Edg/120")),
        "Edge on Unknown OS"
    );
    assert_eq!(
        names.resolve(Some("Mozilla/5.0 Firefox/120 Android")),
        "Firefox on Android"
    );
    assert_eq!(
        names.resolve(Some("curl/8.0 (X11; Linux x86_64)")),
        "Browser on Linux"
    );
    assert_eq!(
        names.resolve(Some(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Safari/604"
        )),
        "Safari on iOS"
    );
    assert_eq!(
        names.resolve(Some(
            "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) Safari/604"
        )),
        "Safari on iOS"
    );
    // Edge also names Chrome and Safari.
    assert_eq!(
        names.resolve(Some(
            "Mozilla/5.0 (Windows NT 10.0) Chrome/120 Safari/537 Edg/120"
        )),
        "Edge on Windows"
    );
}

#[test]
fn the_os_family_comes_from_the_user_agent() {
    let detect = |agent| DefaultOsFamilyDetector.detect(Some(agent));
    assert_eq!(
        detect("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)"),
        DeviceOsFamily::Ios
    );
    assert_eq!(
        detect("Mozilla/5.0 (X11; Linux x86_64)"),
        DeviceOsFamily::Linux
    );
    assert_eq!(detect("weird-bot"), DeviceOsFamily::Unknown);
    assert_eq!(
        detect("Mozilla/5.0 (Linux; Android 14)"),
        DeviceOsFamily::Android
    );
    assert_eq!(
        detect("Mozilla/5.0 (Windows NT 10.0)"),
        DeviceOsFamily::Windows
    );
    assert_eq!(
        detect("Mozilla/5.0 (Macintosh; Intel Mac OS X)"),
        DeviceOsFamily::MacOs
    );
    assert_eq!(
        DefaultOsFamilyDetector.detect(None),
        DeviceOsFamily::Unknown
    );
    assert_eq!(DeviceOsFamily::MacOs.as_str(), "macos");
    assert_eq!("ios".parse::<DeviceOsFamily>(), Ok(DeviceOsFamily::Ios));
}

#[test]
fn remember_tokens_hash_to_sha256_hex() {
    assert_eq!(
        Sha256RememberTokenHasher.hash("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
