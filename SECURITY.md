# EncryptIt security

This page explains how EncryptIt encrypts your files, in plain terms, with pointers to the code so anyone can check it.

## What EncryptIt does

- **age format.** Files are encrypted to the open age format: a random file key, wrapped with your password using scrypt (work factor 2^17), and the data encrypted with ChaCha20-Poly1305, which also detects any change (`AgeCodec.kt`). Files open in any age tool on a computer.
- **7-Zip format.** Archives use 7-Zip's AES-256 encryption, made by the bundled 7-Zip program (`TaskEngine.kt`). 7-Zip runs as its own program; its source is in `third_party/` and `tools/build-native.sh` rebuilds it.
- **Your password is not kept.** It is used for the task and then cleared.
- **Optional lock.** EncryptIt can require your phone's PIN, password or fingerprint, and hide its screens from screenshots and the recent-apps preview.

## Permissions

No internet permission. Files are reached only through Android's own file picker. Android backup is switched off. No accounts, adverts, trackers or analytics.

## Check the APK matches this code

Every release is checked automatically: the **Verify release** workflow builds EncryptIt from this source and compares every file inside the published APK with its own build. The only files allowed to differ are the signature files, which only the original signing key can make, and Android's start-up speed hints in `assets/dexopt/`, which the build tools write slightly differently on each machine. You can run the same check yourself with `.github/verify_apk.py`.

## Reporting a problem

If you find a security problem, please email **hello@torusapps.com** with "EncryptIt security" in the subject, rather than opening a public issue. Reports are read by the developer, and confirmed issues are fixed and credited (with your permission) on torusapps.com.
