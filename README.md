# Enclave

An encrypted file vault for Android, with no ads, no analytics and no internet permission.

## What it does

- Keeps any files encrypted, with folders, search, thumbnails and a duplicate finder
- Checks each file reads back correctly before it can delete the original
- A built-in viewer for photos, GIFs, videos and audio that plays straight from the encrypted file
- A password plus optional keyfiles, and duress passwords that open a decoy vault or wipe silently
- Locks when the screen turns off, and blocks screenshots and other apps' overlays
- Can hide behind a disguise, including a working calculator
- Shares only to apps you pick, and strips location and camera details from photos it shares
- Encrypted backups you can restore on another phone

Files are encrypted with AES-256-GCM under a key sealed by the phone's security chip, inside fixed-size containers that don't show how many vaults or files there are. Enclave hasn't been audited; if being found out could put you in danger, don't rely on it alone. [docs/DETAILS.md](docs/DETAILS.md) has the security model and every known limit.

## Install

Download the APK from [Releases](https://github.com/anti-ghostsec/Enclave/releases) and check its signature:

```
apksigner verify --print-certs Enclave-x.y.z.apk
```

The certificate SHA-256 must be `bd2d31089aa7a884ada7736ebcf2ecff5510c8376d8cd9ae08794db53b6f063f`.

## Build

Needs the Android NDK r29 and Rust with the `aarch64-linux-android` and `x86_64-linux-android` targets.

```
./gradlew assembleDebug
./gradlew testDebugUnitTest
```

Release signing comes from your own `~/.gradle/gradle.properties` (`ENCLAVE_STORE_FILE`, `ENCLAVE_STORE_PASSWORD`, `ENCLAVE_KEY_ALIAS`, `ENCLAVE_KEY_PASSWORD`).
