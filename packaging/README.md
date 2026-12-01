# Packaging & release

How a standalone, signed and notarized `safemaxxing` is built for macOS (one build per
architecture) and shipped through a GitHub release and a Homebrew tap.

## Files

| File | Role |
| --- | --- |
| `entrypoint.py` | PyInstaller entry point: runs the Typer CLI. |
| `safemaxxing.spec` | PyInstaller spec, onedir, host architecture (bundles Textual + its `.tcss`, psutil, and rumps/PyObjC for `menubar`). |
| `entitlements.plist` | Hardened-runtime entitlements needed to notarize a Python build; library validation and DYLD variables stay enforced (see the file). |
| `build_release.sh` | Build → codesign → tarball → signed `.pkg`. |
| `../.github/workflows/release.yml` | Test matrix, keychain import, build, notarize, staple, publish. |
| `../Formula/safemaxxing.rb` | Homebrew formula (lives in the tap repo). Installs the release tarball for non-root use, with no `brew services` block: a root daemon must not run from the user-writable prefix, which is what the `.pkg` is for. |

## Build locally (unsigned)

```sh
uv sync --extra menubar      # the bundle includes rumps; the spec refuses to build without it
uv pip install pyinstaller
./packaging/build_release.sh        # dist/safemaxxing-<version>-<arch>.tar.gz
```

With `SIGN_IDENTITY` (and `INSTALLER_IDENTITY`) set and the matching Developer ID keys in the
keychain, the same script signs the bundle and builds the `.pkg`.

### Try the `watch` daemon without a release

`daemon install` only accepts a root-owned bundle, so install the local build the way the
`.pkg` would:

```sh
sudo rm -rf /usr/local/libexec/safemaxxing
sudo mkdir -p /usr/local/libexec
sudo cp -R dist/safemaxxing /usr/local/libexec/safemaxxing
sudo chown -R root:wheel /usr/local/libexec/safemaxxing
sudo chmod -R go-w /usr/local/libexec/safemaxxing
sudo /usr/local/libexec/safemaxxing/safemaxxing daemon install
/usr/local/libexec/safemaxxing/safemaxxing daemon status
```

Undo with `daemon uninstall`, then remove `/usr/local/libexec/safemaxxing`.

## Release flow

Tag `vX.Y.Z` and push: `release.yml` runs the full gate on `macos-latest` and `macos-15-intel`
(Python 3.12/3.13), then on each architecture builds, signs with the hardened runtime,
packages a `.pkg`, submits it to Apple with `notarytool submit --wait`, staples the ticket, and
attaches the per-arch tarballs and `.pkg`s to the GitHub release, with `safemaxxing.rb`: the
tap's formula filled in with the version and the tarballs' SHA-256s. A tag with a suffix
(`v0.2.1-rc1`) publishes a pre-release.

With **none** of the secrets below set, the release is unsigned: tarballs and formula only, no
`.pkg` and no notarization, and the release notes say so. With some but not all, the build fails
naming the missing ones.

## Required repository secrets

| Secret | What |
| --- | --- |
| `MACOS_CERTIFICATE_P12` | base64 of the Developer ID Application **and** Installer certs (`.p12`). |
| `MACOS_CERTIFICATE_PASSWORD` | password for that `.p12`. |
| `KEYCHAIN_PASSWORD` | any password for the ephemeral build keychain. |
| `MACOS_SIGN_IDENTITY` | `Developer ID Application: Name (TEAMID)`. |
| `MACOS_INSTALLER_IDENTITY` | `Developer ID Installer: Name (TEAMID)`. |
| `AC_API_KEY_ID`, `AC_API_ISSUER_ID`, `AC_API_PRIVATE_KEY` | App Store Connect API key for `notarytool`. |

## What has been verified

- **Verified on macOS 27 (arm64):** the PyInstaller spec builds and the frozen binary runs
  (`version`, `--help` and `doctor` work, so psutil and the bundled `.tcss` load);
  `build_release.sh` builds and tars end to end unsigned; `entitlements.plist` passes
  `plutil -lint`; `release.yml` is valid YAML; `safemaxxing.rb` passes `ruby -c`.
- **Not verified here (needs a Developer ID and Apple credentials):** code signing,
  `.pkg` creation, notarization and stapling, and the end-to-end Actions run. These follow
  Apple's documented flow but should be dry-run on a real signing setup before the first tag.
