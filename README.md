<p align="center"><img src="screens/encryptit-icon.svg" width="96" height="96" alt="EncryptIt icon"></p>

<h1 align="center">EncryptIt</h1>

<p align="center"><b>Encrypt files and folders with a password.</b><br>A free Android app. No adverts, no tracking, no internet access.</p>

<p align="center"><a href="https://torusapps.com/encryptit/"><b>Download EncryptIt APK</b></a> &nbsp;·&nbsp; <a href="https://torusapps.com/apps/">All Torus apps</a> &nbsp;·&nbsp; <a href="https://torusapps.com/encryptit/privacy/">Privacy policy</a></p>

<p align="center"><img src="screens/encryptit-1.webp" width="220" alt="EncryptIt screen 1"> <img src="screens/encryptit-2.webp" width="220" alt="EncryptIt screen 2"> <img src="screens/encryptit-3.webp" width="220" alt="EncryptIt screen 3"></p>

## Open source

EncryptIt is free and open source under the [GNU GPL version 3](LICENSE), with the additional terms in [NOTICE](NOTICE). Anyone can read the code, check what it does and build it themselves.

- **Source code:** the [`EncryptIt/`](EncryptIt/) folder.
- **How it is secured:** [SECURITY.md](SECURITY.md) explains what it protects against and how.
- **Every release can be checked:** the [Verify release](../../actions/workflows/verify.yml) workflow builds EncryptIt from this code and confirms the published APK matches it file for file (apart from its signature).
- **Forks are welcome,** but they must keep the credit "Based on EncryptIt by Jonathan Jackson – torusapps.com" in their About screen, use their own name and icon, and stay under GPL-3.0.
- **Questions and ideas:** [Torus Apps community](https://github.com/CustomGPTer/torus-community/discussions).

### Build it yourself

JDK 21 and the Android SDK:

```
cd EncryptIt
echo "sdk.dir=/path/to/android-sdk" > local.properties
./gradlew :app:assembleRelease
python3 ../.github/verify_apk.py EncryptIt.apk app/build/outputs/apk/release/app-release-unsigned.apk
```

Without the signing files the build is left unsigned. The last line compares your build with an APK downloaded from torusapps.com or the Releases page.

## About EncryptIt

EncryptIt locks files and folders with strong password encryption on your phone, in 7z and age formats, and opens encrypted archives, with a password generator and private storage. No internet permission.

### Encrypt

- **7z with AES-256:** Opens with 7-Zip and other archivers.
- **age format:** Modern password encryption.
- **Folders:** Keep subfolders and their structure.
- **Two copies:** Keep one inside EncryptIt, save one to a folder you choose, or both.
- **Originals:** Never deleted. An optional guide helps you test the copy before you remove them yourself.

### Decrypt and check

- **Open archives:** Decrypt into a folder you choose.
- **Verify:** Check an archive is intact.
- **Password generator:** With a strength estimate.

## Download the EncryptIt APK

- **Official download:** [torusapps.com/encryptit](https://torusapps.com/encryptit/), with the app's screens, release notes and privacy X-ray.
- **From GitHub:** the APK is attached to each release on the [Releases page](https://github.com/CustomGPTer/encryptit/releases).
- **Needs:** Android 10 or later. **Works on:** phones, tablets, foldables.
- **Updates:** the free [Torus Apps](https://torusapps.com/torusapps/) app installs every Torus app and keeps them up to date.

## Privacy

| Adverts | Trackers | Internet access |
| :---: | :---: | :---: |
| None | None | No |

Full details: [privacy policy](https://torusapps.com/encryptit/privacy/) and [terms of use](https://torusapps.com/encryptit/terms/).

---

EncryptIt is developed by Jonathan Jackson and is one of the free Android apps at [Torus Apps](https://torusapps.com/), all with no adverts and no tracking. Questions: [hello@torusapps.com](mailto:hello@torusapps.com).

If it's useful to you, you can [buy me a coffee](https://torusapps.com/coffee?from=github). Even one helps, and nothing is ever locked.
