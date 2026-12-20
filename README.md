# Strix's Dependency Firewall

Stops malicious packages before they install. Built by [Strix](https://strix.ai): read [the blogpost](https://www.strix.ai/blog/firewall-announcement).

Screening runs on your device: downloads go straight to the registry, never through a Strix server.
Each package's name and version are looked up [Strix's malicious-package blocklist](https://github.com/usestrix/firewall-blocklist), so installs are blocked system-wide *before* reaching your machine.

https://github.com/user-attachments/assets/835411b1-5c89-409f-b98a-cb238310429c

## Install

**Machine-wide**, from the [latest release](https://github.com/usestrix/firewall/releases/latest):

- macOS: open `Firewall.pkg`, then approve the extension when macOS asks.
- Windows: run the `.msi` as an admin.

**Prefix-mode**

cargo:
```sh
cargo install strix-firewall
```

curl: 
```sh
curl -LsSf https://github.com/usestrix/firewall/releases/latest/download/strix-firewall-installer.sh | sh
```

Powershell:
```powershell
powershell -c "irm https://github.com/usestrix/firewall/releases/latest/download/strix-firewall-installer.ps1 | iex"
```

Installed with curl or Powershell, it updates with `strix-firewall-update`.

## Platforms

| | Machine-wide | Command prefix |
|---|---|---|
| macOS 13+ | ✅ Apple silicon or T2 chip | ✅ |
| Windows 10/11, x86-64 | ✅ with a TPM 2.0 | ✅ |
| Linux (glibc 2.35+), x86-64 or arm64 | 🚧 Coming Soon | ✅ |

## Supported registries

| Registry | Package managers |
|---|---|
| npm | npm, pnpm, bun |
| PyPI | pip, uv, pdm, pipenv |
| crates.io | cargo |
| Go module proxy | go |
| RubyGems | gem |

Mirrors of these, such as Artifactory or Nexus, can be added in via a config file.

## Features

- **Up-to-the-minute data:** Strix constantly monitors updates to top packages (covering 99% of installed packages) to scan for malware, and publishes the results. We also consult [OSSF's blocklist](https://github.com/ossf/malicious-packages) and [OSV](osv.dev), as well as other public reports. Updates take effect without any user action.
- **Holds back new versions.** New packages are blocked by default, since malware is usually detected within a day. (Although this can be disabled, configured, and bypassed).
- **Alerts you.** On macOS and Windows a popup names the blocked package and links its advisory.
- **Two modes:**
  - **Machine-wide:** screens downloads from every app, across your entire machine.
  - **Command prefix:** e.g., `firewall npm install left-pad`, or create an alias with `alias npm='firewall npm`.

## Configuration

Settings are in a `config.json`:

- Machine-wide: `/Library/Application Support/Firewall/` on macOS, `%ProgramData%\Strix Firewall\`
  on Windows. Only an admin can edit it; restart from the menu bar or tray to apply. Anyone on the
  machine can read it, so `api_key` is kept in a `service.json` beside it, which only admins can
  read and command-prefix runs do not see. Signing in on macOS or `STRIX_API_KEY` at install on
  Windows saves it there; do not create it by hand.
  On macOS, **Settings…** in the menu bar edits the hold, the allow window, `fail_open`, `telemetry`
  and `api_url`.
- Command prefix: `~/.config/firewall/` on Linux, `~/Library/Application Support/com.usestrix.firewall/`
  on macOS, `%APPDATA%\usestrix\firewall\config\` on Windows.

```json
{
  "min_age_hours": 48,
  "allow": { "npm": [{ "name": "left-pad", "version": "1.3.0" }] },
  "registries": {
    "npm": ["https://npm.example.com/"],
    "pypi": ["https://pypi.example.com/"]
  },
  "telemetry": false
}
```

| Key | Default | |
|---|---|---|
| `min_age_hours` | `24` | How long new versions are held back. `0` turns this off. |
| `allow_window_minutes` | `5` | After you allow a held package, how long the rest are let through: from the same process on macOS, from any elsewhere. `0` turns this off. |
| `allow` | none | Packages exempt from the hold, by ecosystem (`npm`, `pypi`, `cargo`, `gem`, `go`). Omit `version` for every version. Known malware is still blocked. |
| `block` | none | Packages always blocked, even if allowed, in the same form. An optional `reason` is shown with the block. |
| `registries` | none | Mirrors, by the registry they copy (`npm`, `pypi`, `gem`, `go`, `cargo/index`). Both modes screen every mirror listed; command-prefix mode also downloads from the first one. |
| `fail_open` | `true` | Allow a package when it can't be checked. |
| `telemetry` | `true` | Log anonymized usage events to Strix. |
| `port` | `8080` | Local port for command-prefix mode. |
| `api_key` | none | A Strix API key with `firewall:read` and `firewall:report`. Machine-wide it goes in `service.json`; on Windows `msiexec /i strix-firewall-x86_64-pc-windows-msvc.msi STRIX_API_KEY=...` puts it there at install. Applies your organization's settings from the Strix app, which win over this file's, and its allow list adds to this one. |
| `api_url` | `https://app.strix.ai/api/v1` | Where the Strix app is. |

## Reporting to your Strix organization

On macOS, while screening is running, choose **Sign In…** in the menu bar, then **Sign In** in Settings.
Your browser opens; confirm the code that Settings shows. If you belong to several organizations,
pick one under **Report to**.

- Blocked installs are reported to that organization with this device's name. Its admins see them on
  the Firewall page of the Strix app.
- The organization's settings win over this machine's, and those are greyed out in Settings.
- A sign-in lasts 90 days. When it ends the app asks you to sign in again; until you do, nothing is
  reported and the organization's settings stop applying. **Sign Out** is in Settings.
- For a self-hosted Strix, choose **On-prem URL** beside **Sign In** and enter its address.
- On Windows and Linux, set `api_key` instead.

## Developing the macOS app

`macos/build.sh debug` builds a test copy and packages it as `macos/build/Firewall.pkg`. It needs `xcodegen`, and a `macos/.env` that sets `TEAM` (the Apple developer team ID). `macos/build.sh` makes a release build and also needs `NOTARY_PROFILE`.

### Switching between a test build and a release

A test build and a release are signed differently, and the installer will not replace an app with an older build. Switching either way takes three steps.

1. Remove the installed app, and the installer's record of it:

   ```sh
   sudo rm -rf /Applications/StrixFirewall.app
   sudo pkgutil --forget com.usestrix.firewall
   ```

2. Remove the firewall's keychain entries. Only the build that made them can read them, and the firewall makes new ones when it starts.

   ```sh
   sudo security delete-generic-password -s com.usestrix.firewall -a ca /Library/Keychains/System.keychain
   sudo security delete-generic-password -s com.usestrix.firewall -a enclave-key /Library/Keychains/System.keychain
   ```

3. Install the other package, then click **Start screening**.

### When screening does not start

Read the firewall's log:

```sh
/usr/bin/log show --last 5m --info --predicate 'subsystem BEGINSWITH "com.usestrix.firewall"'
```

| Log line | Cause | Fix |
|---|---|---|
| `SecKeychainFindGenericPassword failed (OSStatus -25308` | The keychain entries were made by a differently signed build | Step 2 above |

To check which build is installed:

```sh
defaults read /Applications/StrixFirewall.app/Contents/Info.plist CFBundleVersion
systemextensionsctl list | grep usestrix
```

## License

Apache 2.0. See [LICENSE](LICENSE).
