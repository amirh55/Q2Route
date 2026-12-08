<p align="center">
  <img src="assets/branding/q2route-app.png" width="96" alt="Q2Route logo">
</p>

<h1 align="center">Q2Route</h1>

<p align="center">
  <b>Per-app proxy router for Windows: a free, open Proxifier alternative.</b><br>
  Send each app <b>Direct</b>, through a <b>SOCKS5 / HTTP proxy</b> (v2rayN, Xray, V2Ray…), or <b>Block</b> it, with DNS leak protection built in.
</p>

<p align="center">
  <a href="https://github.com/amirh55/Q2Route/releases/latest"><img src="https://img.shields.io/github/v/release/amirh55/Q2Route?label=download" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20x64-0078D6" alt="Windows 10 and 11, x64">
  <img src="https://img.shields.io/badge/made%20with-Rust-B7410E" alt="Made with Rust">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License"></a>
</p>

<p align="center">
  <img src="docs/screenshots/dashboard.png" width="760" alt="Q2Route dashboard: groups routed Direct, Proxy or Block, with live upload and download speed">
</p>

## What is Q2Route?

Q2Route is a **Windows traffic router** that decides, per app and per site, whether a connection goes **direct**, through a **proxy**, or is **blocked**. It works like Proxifier, but is built for people who run a local proxy client such as **v2rayN** or **Xray** and want **split tunneling** without setting a proxy inside every program.

It captures traffic with **WinDivert**, so apps that ignore system proxy settings (games, launchers, CLI tools) are routed too. The main goal: **your real IP never leaks**, including through DNS.

## Features

- **Per-app routing:** pick a running process, an `.exe` or a whole folder and route it Direct, through a proxy, or Block it.
- **Groups & rules:** route by domain (`*.example.com`), IP range, GeoIP and GeoSite lists, or app (optionally with its child processes). A catch-all group decides everything else.
- **SOCKS5 and HTTP proxies**, with optional username and password.
- **DNS leak protection:** DNS for proxied apps is resolved through the proxy; DNS-over-HTTPS bypasses are blocked.
- **Kill switch** (optional): blocks proxied traffic while Q2Route is stopped, crashed or still starting.
- **Live connections view:** every connection grouped by app, with its route and the rule that chose it. Block an app's internet in one click.
- **Test a domain:** see which route a site would take and why, then add it to a group.
- **Data usage** per app and group, and a **tray icon** with live traffic.
- **Encrypted passwords:** proxy passwords are stored with Windows DPAPI, never in plain text.
- **Backup and restore** of your settings, an **installer**, and **in-app updates**.

<p align="center">
  <img src="docs/screenshots/connections.png" width="760" alt="Q2Route connections view: connections grouped by app with route and traffic">
</p>

## Download and install

1. Download **`Q2Route-Setup-<version>.exe`** from the [latest release](https://github.com/amirh55/Q2Route/releases/latest).
2. Run it (administrator rights are needed to install the routing service).
3. Open Q2Route, add your proxy on the **Proxies** page (for v2rayN the default is SOCKS5 `127.0.0.1:10808`), and press **Start**.

**Requirements:** Windows 10 or 11, 64-bit. Close Proxifier or other traffic redirectors first; two redirectors on one PC break each other.

A portable `.zip` is also attached to every release.

## How it works

- `q2route-service.exe` runs as a Windows service. It uses WinDivert to see each new connection, finds the app that opened it, and applies your rules.
- Proxied connections are handed to a local relay that forwards them to your SOCKS5 or HTTP proxy; Direct connections pass untouched; Blocked ones are dropped.
- `q2route.exe` is the desktop app (built with egui). It talks to the service over a local named pipe and never handles your passwords.

## Troubleshooting

- **No internet after stopping Q2Route with the kill switch on:** that's the kill switch working. Start Q2Route again, or turn it off from an administrator PowerShell:
  ```powershell
  & "C:\Program Files\Q2Route\q2route-service.exe" killswitch off
  ```
- **Logs:** `C:\ProgramData\Q2Route\logs`, or the **Log** page in the app.

## Build from source

Requires Rust (stable, MSVC toolchain) on Windows.

```powershell
cargo build --release
cargo test --workspace
```

The installer is built with `scripts\package.ps1 -Setup` (needs Inno Setup 6).

## فارسی

**Q2Route** یک برنامه‌ی رایگان برای ویندوز و **جایگزین Proxifier** است. با آن مشخص می‌کنید هر برنامه یا هر سایت **مستقیم** وصل شود، از **پروکسی** (مثل v2rayN و Xray) رد شود یا **مسدود** شود (Split Tunneling).

- مسیریابی جداگانه برای هر برنامه و هر گروه از سایت‌ها، با پشتیبانی از GeoIP و GeoSite (مثلاً سایت‌های ایرانی مستقیم و بقیه از پروکسی).
- جلوگیری از نشت DNS و IP واقعی.
- Kill switch اختیاری، نمایش زنده‌ی اتصال‌ها، آمار مصرف، و رمزگذاری پسورد پروکسی.
- نصب ساده با Installer و آپدیت از داخل برنامه.

**دانلود:** فایل `Q2Route-Setup` را از [آخرین نسخه](https://github.com/amirh55/Q2Route/releases/latest) بگیرید، نصب کنید، پروکسی خود را در صفحه‌ی Proxies اضافه کنید و Start را بزنید.

## License

Q2Route is released under the [MIT License](LICENSE).

---

Q2Route bundles [WinDivert](https://reqrypt.org/windivert.html) (LGPL v3); see `WinDivert-LICENSE.txt` in the install folder.
