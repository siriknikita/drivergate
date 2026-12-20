# DriverGate for everyone: website and Mac app

A one-screen-at-a-time interface for people who know nothing about drivers:

1. **Choose the file.** Drop it on the page, or click "Choose a file".
2. **See what we found.** One headline, one sentence, at most five plain facts,
   and one thing to do next.
3. *(Optional)* **Compare with the original.** If they have the copy from the
   device maker's website, we tell them whether the file they found was changed.

**Several files at once.** Choose or drop more than one file and they are checked one
after another (with a progress bar and "Cancel"), then listed with the most worrying
first. Clicking a file opens its full result, with a way back to the list; comparing it
with an original updates its row. Anything that isn't a driver, or can't be read, stays
in the list with a short explanation instead of stopping the check.

The wording comes from `src/plain.rs` (tested to contain no technical terms) and
is identical in the website, the Mac app and `drivergate check`.

A file is accepted when it ends in `.sys`, or when its contents are in the Windows
program format, whatever it is called (downloaded samples often end in `.bin` or have
no extension). The page reads only the first bytes to decide. The file picker shows
`.sys` and `.bin` files; anything else that is dropped is checked by content, and if it
isn't a Windows program the user gets a short explanation instead of a check.

## Examples for demos

Below the drop area, "No driver file? Try an example" offers five one-click demos:
a normal driver (green), a driver that does more than it should (orange), a changed
copy compared with the original (orange, full comparison flow), the same driver
built again (green), and three drivers checked together. Each example also has a "Download" button so a presenter can save
the file and drag it in by hand (the comparison and several-files examples download
a .zip holding their files); downloads are hidden inside the Mac app, where the
examples still run.

The examples are the harmless test drivers compiled from `fixtures/src` (see
`fixtures/PROVENANCE.md`), embedded in `examples.js` by `web/build.sh`. They are
unsigned and cannot be loaded on a normal Windows installation. No real-world driver
samples are bundled.

## Languages

English and Ukrainian. The page follows the browser's (or the Mac's) language and has an
"English / Українська" switch in the header; switching redraws the current result in the
new language without re-choosing files. Interface wording lives in `web/site/i18n.js`;
result wording comes from the engine (`src/plain.rs` with Ukrainian in `src/plain_uk.rs`),
so the website, the Mac app and `drivergate check --lang uk` say exactly the same thing.
Tests fail if any result sentence lacks a Ukrainian version, or if a Ukrainian result
contains technical terms or leftover English words.

## Privacy and safety

The checking engine is the same Rust code as the command line, compiled to
WebAssembly and embedded in `engine.js`. It runs **inside the visitor's browser**:
the file is read locally and never uploaded. Nothing is installed or opened. A
server, if used, only delivers static files. The page has a strict Content Security
Policy (no remote resources), and the Mac window refuses to navigate anywhere else.

## Build

```sh
rustup target add wasm32-unknown-unknown     # once
sh web/build.sh                              # writes web/site/engine.js (~1.8 MB)
node web/test/engine-parity.mjs              # browser engine == command line, on every fixture
sh app/build.sh                              # Mac app: app/build/DriverGate.app
```

The site works opened straight from disk (double-click `web/site/index.html`) as well
as from a web server. `web/test/preview.html` is a development-only page that renders
stored results for visual checks. It is not part of the site.

Mac app self-test (opens the window for a few seconds, saves a picture, quits; set
`DRIVERGATE_SELFTEST_EXAMPLE=several` instead of the files to see the list of results):

```sh
DRIVERGATE_SELFTEST_FILE=found.sys DRIVERGATE_SELFTEST_ORIGINAL=original.sys \
DRIVERGATE_SELFTEST_OUT=/tmp/result.png app/build/DriverGate.app/Contents/MacOS/DriverGate
```

## Hosting

Live at **http://drivergate.palebrick.tech:8080** (needs the `drivergate` A/AAAA records in
Hostinger's DNS for `palebrick.tech`, pointing at the VPS like `studio`).

- **Where:** the shared Hostinger VPS (ssh alias `hostinger`), in `~/drivergate` of the
  `deploy` user: `site/` (the six files), `Caddyfile`, `docker-compose.yml`.
  Compose project `drivergate`, container `drivergate-web-1` (`caddy:2-alpine`, host
  network, read-only, all capabilities dropped except `NET_BIND_SERVICE`,
  `no-new-privileges`, 0.25 CPU, 64 MB). No access log is kept.
- **Why port 8080 and plain HTTP:** ports 80/443 belong to PixelMosaic's Caddy, whose
  configuration is deliberately left untouched. Without 80/443 Let's Encrypt cannot issue
  a certificate, so there is no HTTPS. Consequence: a network attacker between visitor and
  server could alter the page; acceptable for a demo, not for production use.
- **Firewall:** one ufw rule, `8080/tcp ALLOW`, commented "DriverGate website".
- **Deploy / update:** `sh deploy/deploy.sh` builds the site, uploads only the six files,
  validates the Caddyfile, recreates the container and checks that the page and engine answer.
- **Remove:** `ssh hostinger 'cd ~/drivergate && docker compose down'`, then
  `sudo ufw delete allow 8080/tcp` on the server.

## Known limits

- The drag-and-drop gesture in the Mac window has not been tested automatically.
  The self-test drives the same code path from inside the page. The file picker and
  the result screens are verified.
- The Mac app is ad-hoc signed for this machine only. Sharing it with other people
  would need Apple Developer ID signing and notarization.
- The website needs a browser from roughly 2021 or later (WebAssembly; `color-mix` is
  used only for a hover tint).
