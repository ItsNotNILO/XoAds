# 🚫 Xô Ads — whole-home ad blocking on an ESP32

🇺🇸 English | [🇧🇷 Português](README.pt-BR.md)

> *"Xô" is Portuguese for "shoo!" — as in "shoo, ads!"*

Xô Ads is a DNS sinkhole that runs on a tiny, cheap ESP32 board: every
device on your network asks it to resolve domains, and known ad/tracker
domains get an empty answer (`0.0.0.0`), so the ad never loads. Everything
else resolves normally through an upstream resolver (Quad9/Cloudflare by
default, DNS-over-HTTPS optional).

Written from scratch.

> 🛑 **Installer suspended — do not flash v1.1.1 or v1.1.2** (critical
> bug: the panel and first-setup screen never load).
>
> **Status as of Dec 23, 2026:** the fix passed its first
> real-hardware test (ESP32-C3 Super Mini): the initial setup
> screen and the panel both loaded — exactly what was broken. The
> full test isn't finished yet (blocklist upload and actual
> blocking still to validate), so the installer remains suspended
> and there is still no installable version. The classic ESP32
> builds, but has not been tested on real hardware yet.
>
> **Upgrading:** v1.1.1 → v1.1.2 is a normal OTA update from the
> panel. From v1.1.0 or older, reflashing via the installer/USB is
> required (partition change; OTA cannot move partitions), and that
> reflash **erases the Wi-Fi settings, the admin password and the
> blocklist**: export a backup first, set the board up again and
> re-upload the blocklist afterwards.
>
> **v1.1.2** fixes findings from an independent external audit: exact
> Origin/Referer host validation on the setup form (lookalike domains
> such as `xoads.local.attacker.example` no longer pass), uploads
> never forwarding bytes beyond the declared Content-Length, and test
> build warnings (host tests now run with warnings as errors).
>
> 🌐 **Website / browser installer:** https://itsnotnilo.github.io/XoAds/

## What it does better

- **Web OTA updates** with dual A/B partitions — no USB cable needed
  after the first flash. OTA requires login + CSRF header, refuses
  downgrades and invalid images, and a panic-looping image rolls back
  (the app only marks itself valid after a healthy minute). There is
  no cryptographic signature: whoever holds the admin password can
  install firmware, so protect that password. **v1.1.1 note:** the
  partition table changed (dead coredump space moved into the app
  slots, because the C3 image had outgrown its slot), so upgrading to
  1.1.1 requires **one reflash via the browser installer/USB** — OTA
  cannot move partitions. That reflash **erases the Wi-Fi settings,
  the admin password and the blocklist**, so plan to set the board up
  again and re-upload the blocklist afterwards (export a settings
  backup beforehand if you want one — it contains no passwords).
  From 1.1.1 onwards, updates are normal OTA again.
- **Blocklist with A/B slots**: the binary list is validated (magic +
  CRC32 + sort order) before activation, so a power cut mid-update never
  corrupts the active list. The new list is written into the inactive
  slot (never a third temp copy), and the old slot is deleted after the
  flip, so repeated updates always fit the flash. Optional weekly
  auto-update from a URL (in v1.1.1 it no longer needs 6 hours of
  continuous uptime to run, so short power cycles don't starve it).
- **CNAME-cloaking detection**: trackers hiding behind first-party CNAMEs
  are caught by inspecting the response.
- **DNS-over-TCP** on port 53 for large/truncated answers.
- **Cache** of 32 full responses with TTL aging and negative caching;
  32 concurrent queries in flight (max 8 per client, identical queries
  coalesced), secondary-upstream retry after 900 ms
  and SERVFAIL at 2.8 s, so clients never hang.
- **Category switches** (all off by default): 🔞 adult, 🎰 gambling
  (including Brazilian betting sites), 📱 social networks, 🎬 streaming,
  🎮 online games and 🦠 extra malware/phishing. These are curated lists
  of the best-known domains per category (438 entries, 433 effective) — strong
  coverage, **not total**: a full adult list alone has tens of thousands
  of domains and cannot fit an ESP32. Adult also forces SafeSearch and
  YouTube Restricted — and only the real search/video hosts are
  rewritten, never Gmail/Drive. The malware list has no whole-TLD
  entries and does not block security-research sites. The always-allow
  list wins over blocking/categories, but **not** over SafeSearch.
  Side effects to know: 📱 Social also takes down WhatsApp, Telegram
  and Discord; 🎮 Games also takes down Steam, Epic, Ubisoft and Riot.
- **Security**: admin login, CSRF protection, per-client
  rate limiting, upstream anti-spoofing guard, `SameSite=Strict` cookie,
  **validated TLS** for DoH/update checks/blocklist downloads (pinned
  root CAs: DigiCert G3/G2, ISRG X1, GTS R1, GlobalSign R3 and Sectigo R46 —
  an unknown CA fails closed; there is no insecure-TLS fallback) and
  **DNS-rebinding protection** (public answers pointing at private IPs
  are blocked, including SVCB/HTTPS hints; only exact-name local
  records and exact allowlist entries are exempt). Sessions expire,
  there is a logout button, and admin/Wi-Fi passwords can be changed
  in the panel. In v1.1.1, SSIDs and Wi-Fi/admin passwords with UTF-8
  accents (e.g. `ç`, `ã`, `é`) work. A virgin board exposes **only the setup form** (API,
  OTA and reset stay locked until the admin password exists, and the
  setup AP closes after 30 min). The panel is plain **HTTP on your
  LAN** — passwords travel in clear text locally, so never
  port-forward it to the internet. The Wi-Fi password is stored in
  NVS without flash encryption (anyone with physical/flash access can
  read it), and the setup/recovery AP password is public: while that
  AP is open (30 min windows; recovery reopens in a 10-min cycle while
  Wi-Fi is down), a neighbor in radio range who captures the WPA2
  handshake can read the setup traffic — configure promptly and close
  to the board. DNS/panel only serve your own subnet (plus the setup
  AP subnet), not all of RFC1918. Local records only accept internal
  names (`.lan`, `.local`, single-label, ...): a public name pointing
  at a LAN address is refused, including via backup import.
- **DNS-over-HTTPS (optional; v1.1.1 behavior)**: if DoH fails,
  queries fall back to plain UDP so the house stays online — but that
  fallback is **not encrypted**, so queries can leak in clear text.
  If privacy matters more than availability, enable **"Strict DoH
  (no fallback)"** in the panel: then a DoH failure does not fall
  back to plain UDP.
- **Bilingual panel** (🇧🇷/🇺🇸 flags, Portuguese by default), one-click
  "allow this domain" from recent queries, diagnostics with self-test
  (Wi-Fi signal, upstream latency, heap, last list update), settings
  backup export/import as JSON (no passwords inside) and a new-version
  banner from GitHub releases (never auto-updates).
- **Observability**: stats panel, `/healthz`, Prometheus `/metrics`
  (login required), and a recent-queries log that is **off by
  default** for privacy.
- **Host tests** for the DNS parser/hash/CRC (`tests/host_test.cpp`).

Deliberately left out to keep the firmware lean: a 60+ list catalog,
per-device parental controls, LAN device discovery, and DoH as the default
(UDP upstream has much lower latency on an ESP32; DoH is a panel option).
SafeSearch / restricted YouTube are included as simple toggles.

## What it blocks — and what it doesn't

✅ Ads and trackers in websites, apps, Smart TVs and mobile games.

❌ **YouTube, Instagram and Facebook ads will not disappear**: they are
served from the same domain as the content. That is true of every DNS
blocker, Pi-hole included. Use a browser blocker for those.

Other honest limitations:

- Apps with built-in encrypted DNS (embedded DoH, Android "Private DNS")
  **bypass** the filter. Turn Private DNS off on devices, or block it at
  the router.
- **No DNS over IPv6 in this version.** On a dual-stack network that
  advertises an IPv6 DNS server (RDNSS), devices can bypass the filter
  silently. Disable IPv6 DNS advertisement in the router (or IPv6
  entirely on the LAN) so devices use the IPv4 DNS you configured.
- If the board powers off or hangs and it is the **only** DNS configured,
  the house loses name resolution ("no internet") until it comes back.
  The watchdog reboots it within ~30 s if something hangs, and you can
  configure an optional **secondary DNS** in the router as a fallback —
  see [Primary vs. secondary DNS](#primary-vs-secondary-dns) for the
  trade-off before deciding.
- Wi-Fi is **2.4 GHz only** (ESP32 limit). Power draw is ~0.5 W.

## Hardware

Any ESP32 classic or ESP32-C3 board with Wi-Fi and **4 MB flash**
(ESP32-C3 Super Mini recommended; classic ESP32 DevKit also works,
but has not been tested on real hardware yet).
ESP32-S3 is **not supported** (never tested; no build env).
Not supported: ESP8266, ESP32-H2 (no Wi-Fi), 2 MB modules.
You need a USB **data** cable for the first flash.

## Install without compiling (release kit)

The [release kit](https://github.com/ItsNotNILO/XoAds/releases/tag/v1.1.2)
ships a complete **factory** image (bootloader +
partitions + firmware in one file) and a ready `blocklist.bin` with
69,234 domains (OISD small):

- ESP32-C3 Super Mini: `XoAds-v1.1.2-ESP32-C3-factory.bin`
- Classic ESP32 (DevKit): `XoAds-v1.1.2-ESP32-factory.bin`

⚠️ **Upgrading from v1.1.0:** the partition table changed, so this
upgrade requires reflashing (installer/USB) and erases the Wi-Fi
settings, the admin password and the blocklist — export a backup
first, set the board up again and re-upload the blocklist.

Flash from the browser, nothing to install: open the
[Adafruit WebSerial ESPTool](https://adafruit.github.io/Adafruit_WebSerial_ESPTool/)
in **Chrome or Edge** on a PC (Web Serial; don't count on Brave), plug the
board in with a USB **data** cable, hold **BOOT**, tap **RST/EN**, release
BOOT, click **Connect** and pick the board's port. Then **Choose a file…**
with your board's factory image, confirm **Offset 0x0**, and click
**Program**. When it finishes, tap RST/EN.

The `firmware-*-v1.1.2.bin` files (without "factory") are the app only:
they are for OTA updates from the panel, **not** for the first flash.

After the first setup (below), open the panel at `http://xoads.local`,
go to **Settings → Ready blocklist**, pick the kit's `blocklist.bin` and
click **Upload blocklist from PC**. No file hosting or Python needed.

## First setup

1. Power the board over USB. It creates the Wi-Fi network
   **`XoAds-Setup`** (password `xoads-setup`).
2. Join it and open **http://192.168.4.1** (turn mobile data off if the
   page doesn't load). Pick your 2.4 GHz Wi-Fi, create the admin
   password (8+ characters), and save. (In v1.1.1 the SSID and the
   Wi-Fi/admin passwords may contain UTF-8 accents.) The optional
   static-IP/gateway fields can stay empty — reserving the IP in the router (next step)
   is the recommended path. The board reboots and joins your network.
3. Find its IP (router client list, or `http://xoads.local`) and
   **reserve that IP in the router** (DHCP reservation) so it never
   changes. Without a reservation, a router reboot can hand it a
   different IP and break DNS for the whole house.

## Point your home at Xô Ads

**Router (recommended, covers everything):** set the board's IP as the
**primary DNS** in the router's DHCP settings, so every device picks it
up automatically. Whether to also set a secondary DNS is your choice —
read the trade-off below first.

### Primary vs. secondary DNS

- **Primary DNS = the board's IP.** This is the one that does the
  blocking.
- **Secondary DNS (optional) = a public resolver**, e.g. Quad9
  `9.9.9.9` or Cloudflare `1.1.1.1`. It is a safety net: if the board
  powers off or hangs, devices fall back to it and the house stays
  online. Without it, a dead board means no name resolution — the house
  looks like it has "no internet" until the board is back.
- **The honest trade-off:** some devices and operating systems don't
  treat the secondary as "only when the primary is down" — they may
  query it even while the board is up, so part of the ads can leak
  through. **Want maximum blocking?** Leave the secondary empty (or set
  it to the board's IP again). **Want to never lose internet because of
  the board?** Set a secondary and accept some leakage.

Step by step (field names vary a little by router, but this is the
generic path):

1. Open the router's admin page (usually `192.168.1.1` or
   `192.168.0.1`) and log in.
2. Find the **LAN / DHCP** section (sometimes under *Network* or
   *Advanced*).
3. **Reserve a fixed IP for the board** (DHCP reservation by MAC
   address) so its IP never changes — the DNS setting points at that IP.
4. In the DNS fields — usually **Primary DNS / Secondary DNS** or
   **DNS 1 / DNS 2** — set primary = board IP, and secondary = empty
   (maximum blocking) or `9.9.9.9` / `1.1.1.1` (fallback).
5. Save. Then renew each device's connection (toggle Wi-Fi off/on, or
   restart the device) so it picks up the new DNS.
6. Open the Xô Ads panel (`http://xoads.local`) and check that queries
   are arriving and being blocked — that's how you know devices are
   really using it.

If your ISP router locks that option, set it per device:

- **Windows:** Settings → Network & internet → Wi-Fi → Properties → DNS
  server assignment → Manual → IPv4 → Preferred DNS = board IP. In
  Chrome/Edge, leave "Use secure DNS" on the system default.
- **Android:** Wi-Fi → gear icon → Advanced → Static IP → DNS 1 = board
  IP; and set **Private DNS** to **Off**.
- **iPhone:** Wi-Fi → (i) → Configure DNS → Manual → board IP only.
- **Smart TV:** Network → IP settings → manual DNS = board IP.

Quick test: `nslookup doubleclick.net <board-IP>` should answer
`0.0.0.0`; `nslookup example.com <board-IP>` resolves normally.

## Blocklist

The firmware ships with only a small, trimmed seed list of the worst
trackers (in v1.1.1 Xiaomi/MIUI and Sentry are no longer blocked
wholesale) — the full list does **not** live inside the firmware. The kit
includes a ready `blocklist.bin` (OISD small, 69,234 domains) to upload
from the panel. To build a fresh one on a PC:

```bash
python3 tools/build_blocklist.py -o blocklist.bin https://small.oisd.nl/
```

OISD small (~69k domains) fits the A/B slots of a 4 MB flash (72k cap).
Bigger lists (AdGuard DNS Filter ~207k, HaGeZi Multi ~202k) overflow that
cap: the builder prunes redundant subdomains and, if still over, keeps
the most general domains — but a curated right-sized list blocks better
than a giant truncated one. The 72k cap is a **firmware limit**: an
8 MB board does not raise it. Upload the generated file from the
panel, or host it at a **public HTTPS URL with a known CA** (raw
GitHub file from your fork works; plain `http://` and self-signed
HTTPS, e.g. a NAS certificate, are **refused** — use the panel upload
for those), paste the URL in the
panel (**Blocklist URL**) and click **Update blocklist now**. With the
URL saved, it auto-updates once a week (in v1.1.1, without needing
6 hours of continuous uptime). The builder accepts hosts,
AdGuard (`||domain^`) and plain domain lists; `--allow domain` excludes
false positives.

> Integrity note: HTTPS downloads validate the TLS certificate against
> pinned root CAs, on top of CRC32 + format/sort validation before
> activation; the old list is kept on any failure, and a host with an
> unknown CA is refused.

## Web panel (`http://xoads.local`)

Bilingual (🇧🇷/🇺🇸 flags, Portuguese by default): stats, pause/resume
(5/30 min), category switches, upstreams, optional DoH with validated
TLS (plain-UDP fallback if DoH fails — queries can leak in clear
text — or "Strict DoH (no fallback)"), blocking mode (null IP or NXDOMAIN), SafeSearch/restricted
YouTube, anti-rebinding toggle, always-allow / always-block lists,
local records (`nas.lan=192.168.1.10`, `*.lab.lan=...`), recent
queries (opt-in) with one-click allow, diagnostics + self-test,
settings backup (JSON, no passwords; import shows a summary and is
strictly validated — in v1.1.1 an old backup/config with a private
upstream, a URL containing credentials or a fragment, over-long
lists, or a public local record may be rejected, with a message
naming the field to fix), new-version banner (sees pre-releases), OTA,
logout, admin/Wi-Fi password change, reboot and factory reset.
Holding **BOOT for 5 s** (after 15 s uptime) also resets everything.
If Wi-Fi drops, the board keeps retrying forever — a slow router
after a power cut no longer strands the house — and after ~45 s it
also reopens the `XoAds-Setup` network so you
can fix it without a reset (in v1.1.1 that recovery AP closes again
after a timeout and can be reopened with a power cycle or the
button) — on an already-configured board that
recovery form requires the current admin password, and the panel/API
stay locked until login (the public AP password unlocks nothing).
Pause (5/30 min) pauses everything together: blocking, categories,
SafeSearch and rebinding protection.

## FAQ

**Will it affect online games or downloads?**
No. Xô Ads only answers what a site's address is — it doesn't carry
your traffic. Ping, gameplay and download speed are untouched. DNS
only comes in when opening the game and logging in. The only
exception: if you turn on the 🎮 **Games** category in the panel, it
blocks platforms and online games on purpose — that's for people who
want to lock games down on the network, not a side effect.

**What if the board goes down?**
The watchdog reboots it within ~30 s if it hangs. If it stays down
(power cut, unplugged) and it's the only DNS configured, name
resolution fails house-wide and everything looks offline. Configuring
an optional secondary DNS (`9.9.9.9` or `1.1.1.1`) in the router keeps
the house online in that case, at the cost of some ads possibly leaking
through it during normal use — see
[Primary vs. secondary DNS](#primary-vs-secondary-dns). Either way, use
a decent USB power supply.

**How do I upgrade?**
From 1.1.1 to 1.1.2: normal OTA from the panel, keeping everything.
From 1.1.0 or older: reflash via the installer/USB (OTA cannot move
partitions), which erases the Wi-Fi settings, the admin password and
the blocklist — export a settings backup first, set the board up
again and re-upload the blocklist afterwards. If importing the
backup is refused under the stricter validation, the message names
the field to fix.

**Do I need a PC running all the time?**
No. Just the board on a USB power supply, ~0.5 W.

## Build from source

With [PlatformIO](https://platformio.org/install) installed:

```bash
pio run -e esp32dev -t upload      # classic ESP32 (DevKit v1)
pio run -e esp32-c3 -t upload      # ESP32-C3
pio device monitor                 # serial log (115200)
```

After the first flash, updates go through the web panel (OTA):
`pio run -e esp32dev` produces `.pio/build/esp32dev/firmware.bin`;
upload it as-is (the version is read from inside the image — OTA
refuses downgrades, factory images and unreadable files; the file
name does not matter) and upload it under **System → Update
firmware**. The build fails if the image exceeds the OTA slot.
PlatformIO platform is pinned (`espressif32@9.0.0`) for reproducible
builds; both boards build by default.

Host tests (DNS parser/hash/CRC, no board needed):

```bash
tools/run_host_tests.sh   # -Wall -Wextra -Wpedantic -Werror
```

## Project layout

```
platformio.ini / partitions.csv   build + flash layout with OTA A/B
src/main.cpp                      DNS proxy, cache, panel, portal, OTA
src/blocklist.{h,cpp}             Bloom filter + binary search on LittleFS
src/dnsutil.h                     pure parser/hash/CRC (host-testable)
src/logic.h                       categories, anti-rebinding, validation
src/certs.h                       pinned root CAs for validated TLS
src/webui.h                       panel + captive portal (no external assets)
src/config.h                      defaults and constants
tools/build_blocklist.py          builds blocklist.bin from public lists
tests/host_test.cpp               host tests
```

## License

MIT — see [LICENSE](LICENSE). Use it, modify it, sell it: just keep the copyright notice.
