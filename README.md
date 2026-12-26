# 🚫 Xô Ads — whole-home ad blocking on an ESP32

🇺🇸 English | [🇧🇷 Português](README.pt-BR.md)

> *"Xô" is Portuguese for "shoo!" — as in "shoo, ads!"*

Xô Ads is a DNS sinkhole that runs on a tiny, cheap ESP32 board: every
device on your network asks it to resolve domains, and known ad/tracker
domains get an empty answer (`0.0.0.0`), so the ad never loads. Everything
else resolves normally through an upstream resolver (Quad9/Cloudflare by
default, DNS-over-HTTPS optional).

Written from scratch.

> ⚠️ **v1.1.3 (r27) pre-release — installer relit on 2026-12-24 for
> the from-zero browser-install test; do not flash v1.1.1 or v1.1.2.**
> In those versions the panel/setup never loads (critical
> `availableForWrite()` always-zero bug). On Dec 23, 2026 the
> real-board smoke (ESP32-C3 Super Mini) passed setup/panel/login,
> the 69,703-domain list, blocking, categories, SafeSearch and OTA;
> in the Dec 24 from-zero test r14 installed/configured but the full list failed to download (seed only); r23/r24 then downloaded it automatically from seed-only on the bench, but a manual update with the list active still failed on TLS memory until r26, which passed on the bench on 2026-12-26 (automatic and manual, 69,703 domains); r27 only moves the SafeSearch + YouTube Restricted switch into the categories card and has not been
> board-retested yet and the classic ESP32 has never been
> hardware-tested. There is no v1.1.3 release/tag yet. Install from
> the site: https://itsnotnilo.github.io/XoAds/ — the default list
> downloads by itself from
> https://itsnotnilo.github.io/XoAds/blocklist.bin (phone-home
> disclosed; clear the URL in the panel to opt out). Already flashed
> v1.1.1/v1.1.2? Recovery is reflashing from the site/USB.
>
> **v1.1.2** fixes findings from an independent external audit: exact
> Origin/Referer host validation on the setup form (lookalike domains
> such as `xoads.local.attacker.example` no longer pass), uploads
> never forwarding bytes beyond the declared Content-Length, and test
> build warnings (host tests now run with warnings as errors).
>
> **v1.1.3 (site pre-release candidate, no release/tag yet)** fixes a second
> external audit: panel uploads (OTA/blocklist) are written directly
> by the HTTP proxy instead of streaming into the loopback web server
> (which deadlocked on the shared thread), the pause deadline clears
> on expiry (millis() wrap could silently disable protection after
> ~24.8 days), SafeSearch answers carry CNAME + address, the board's
> own DNS is pinned without freezing its DHCP lease, and cache/DoH/
> TCP/update-banner/failover edge cases are hardened. Nested DNS
> polling now uses separate buffers per level, and the automatic
> blocklist download no longer overlaps a manual upload. Config is
> dual-written (XCFG1 copy readable by v1.1.2 + XCFG2 with CRC), so
> rollback/downgrade never resurrects a virgin board with an open
> setup AP; OTA rollback is genuinely armed (verifyRollbackLater),
> with the app marking itself valid only after a healthy minute.
> HTTPS fetches (DoH/blocklist/update banner) run on a manual client
> with per-phase stall caps and chunked decoding, so a server
> that stops progressing stalls each phase by at most its cap
> (slow-but-progressing writes reset the stall window; hardware
> test pending; no hard wall-clock guarantee is claimed).
> A later review round (r6, still unpublished) hardened the same
> candidate further: long downloads run in a worker task with
> per-phase connect/handshake/write caps and a persisted failure
> backoff (a blackholed host can no longer panic-loop the board),
> config healing never overwrites a rollback edit, TLD-hijacking
> local records (`*.com=...`) are refused, the pending reserve
> cannot be consumed by rotating spoofed IPs, oversized upstream
> answers get an immediate TC, two upstream SERVFAILs answer at
> once, the panel sends anti-framing headers, and an image that
> boots without Wi-Fi marks itself valid after 5 healthy minutes
> instead of rolling back on the next reboot. A later short round
> (r7, still unpublished) removed name resolution from the DoH
> query path entirely (background-resolved endpoint, invalidated
> on connect/handshake failure, 1.5 s inline stall budget), made long
> downloads abandonable instead of freezing the panel forever,
> added encrypted-DNS canary NXDOMAINs (below), and strips
> Authorization on redirect port changes in the list builder. A
> short round (r8, still unpublished) sets the TLS write
> stall timeout the budget always assumed, makes the DoH
> endpoint pre-refresh respect the failure backoff, invalidates
> the cached endpoint on handshake failure too, and serves the
> `resolver.arpa` DDR zone locally (below). A further short round
> (r9, still unpublished) partitions the DNS cache and query
> coalescing on RD as well as CD/DO and makes SafeSearch DoH
> contention per-call instead of process-global. A short round
> after that (r10, still unpublished) re-budgets the HTTPS
> handshake cap after connect from the time actually remaining
> (a fast connect no longer punishes a slow handshake, and an
> exhausted budget does not invalidate the cached DoH endpoint),
> caches the SafeSearch negative when a contended DoH and its
> TCP fallback both fail, and hardens the host-test/gzip tools.
> A short round after that (r10.1, still unpublished) keeps the
> SafeSearch plain-TCP fallback when DoH is off even if a residual
> strict flag is set (strict only suppresses TCP with DoH actually
> on), pins the HTTPS phase-cap scaling at its thresholds, and
> rewrites the board-smoke checklist as pre-condition/action/
> expected -- including that during a worker download DNS keeps
> being served while the panel waits (bounded by deadline +
> grace), not that the panel answers throughout. A further
> round (r11, still unpublished) fixes a critical proxy bug an
> external audit found in the candidate -- the response relay
> gated on availableForWrite(), which this core's NetworkClient
> always returns as 0, so panel/login/setup never received a
> response; the same line is in the published v1.1.1/v1.1.2, so
> their panel/setup is broken the same way. The relay now sends
> non-blocking with backpressure, large pages are written in
> slices that drain the proxy between them, a query nested
> while another waits on DoH is deferred (UDP) or SERVFAILed
> (TCP) instead of leaking to plaintext upstream in non-strict
> mode, and a too-big chunked DoH answer keeps its TC signal.
>
> **Candidate status:** the text below describes v1.1.3 (r27),
> a **pre-release installable from the site since 2026-12-24,
> with no release/tag yet**; the Dec 23, 2026 smoke passed the
> core on real hardware (ESP32-C3 Super Mini); automatic and
> manual list download passed on the r26 bench on 2026-12-26,
> but r27 is not board-retested yet and the router is not
> pointed at the board yet. **v1.1.1/v1.1.2 must not be
> flashed** (critical panel/setup bug above).
>
> 🌐 **Website (installer, pre-release):** https://itsnotnilo.github.io/XoAds/

## What it does better

- **Web OTA updates** with dual A/B partitions — no USB cable needed
  after the first flash. OTA requires login + CSRF header, refuses
  downgrades and invalid images, and a panic-looping image rolls back
  (the app marks itself valid after 60 healthy seconds with Wi-Fi
  up, or after 5 healthy minutes without Wi-Fi — e.g. the router is
  off after an OTA — so a good image is not rolled back on the next
  reboot; power-cycle inside that window to force a rollback of a
  Wi-Fi-broken image, or fix it via the recovery AP). There is
  no cryptographic signature: whoever holds the admin password can
  install firmware, so protect that password. **v1.1.1 note:** the
  partition table changed in v1.1.1 (dead coredump space moved into
  the app slots, because the C3 image had outgrown its slot), so
  crossing that boundary requires **one USB reflash** — OTA cannot
  move partitions — and that reflash **erases the Wi-Fi settings,
  the admin password and the blocklist** (export a settings backup
  beforehand if you want one — it contains no passwords). Do not
  flash v1.1.1/v1.1.2 themselves (critical panel bug above);
  v1.1.0-or-older boards reflash to v1.1.3 from the site.
- **Blocklist with A/B slots**: the binary list is validated (magic +
  CRC32 + sort order) before activation, so a power cut mid-update never
  corrupts the active list. The new list is written into the inactive
  slot (never a third temp copy), and the old slot is deleted after the
  flip, so repeated updates always fit the flash. On first setup
  the board downloads the full list by itself from the default
  URL (`https://itsnotnilo.github.io/XoAds/blocklist.bin`,
  published with the tested release) once Wi-Fi and the clock are
  up -- no manual upload in the path; until it lands only the
  seed list blocks and the panel says so. **That is a phone-home
  by default** (HTTPS to GitHub Pages on first setup, then
  weekly over download-sourced lists only; a manually uploaded
  list is never silently replaced). Clear the **Blocklist URL**
  in the panel to opt out permanently. Repeated failures back
  off with a persisted delay (first list: 5 min doubling to 1 h;
  weekly: 1 h to 24 h) that rebooting does not reset. If a
  download ever dies for lack of memory for TLS, the board
  reboots **once** and retries right after booting with a clean
  heap (DNS pauses ~1 min; the current list stays active; the
  panel warns before a manual update).
- **CNAME-cloaking detection**: trackers hiding behind first-party CNAMEs
  are caught by inspecting the response.
- **DNS-over-TCP** on port 53 for large/truncated answers.
- **Cache** of 32 full responses with TTL aging and negative caching;
  32 concurrent queries in flight (per-client cap 12-16 by
  history/load, measured on hardware; identical queries coalesced), secondary-upstream retry after 900 ms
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
  in the panel. SSIDs and Wi-Fi/admin passwords with UTF-8
  accents (e.g. `ç`, `ã`, `é`) work. Every panel/API response
  carries anti-framing headers (`X-Frame-Options: DENY`,
  CSP `frame-ancestors 'none'`), so the panel cannot be embedded
  in a frame. A virgin board exposes **only the setup form** (API,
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
  at a LAN address is refused, including via backup import, and so
  is a TLD/suffix-hijacking wildcard (`*.com=...`, `*.lan=...`) —
  use `*.lab.lan=...` or an exact name like `nas.lan=...`.
- **DNS-over-HTTPS (optional)**: if DoH fails,
  queries fall back to plain UDP so the house stays online — but that
  fallback is **not encrypted**, so queries can leak in clear text.
  Mere contention does not leak (v1.1.3 candidate): a query that
  arrives while another waits on DoH is queued briefly (UDP) or
  answered SERVFAIL for retry (TCP), in both modes.
  If privacy matters more than availability, enable **"Strict DoH
  (no fallback)"** in the panel: then a DoH failure does not fall
  back to plain UDP. **Bootstrap (v1.1.3 candidate):** the DoH
  host name (e.g. `dns.quad9.net`) is resolved with plain DNS
  through the configured upstreams (the board's own DNS is pinned
  to them) by a background task, cached for 10 minutes, refreshed
  before expiry (respecting a 30 s failure backoff) and
  invalidated if connecting to it or handshaking with it fails;
  the board then connects by IP with the host name kept for
  SNI/certificate validation. That provider host name — and, for
  the other HTTPS fetches, the blocklist host and
  `api.github.com` — is therefore visible in clear text to the
  upstream; your queries themselves go inside TLS. An IP-literal
  DoH URL needs no bootstrap lookup. Until the first background
  resolution completes, strict mode answers SERVFAIL and
  non-strict mode falls back to UDP.
- **Bilingual panel** (PT/EN switch, Portuguese by default, red/black
  dashboard: cards on desktop, list on phones) with protection state,
  real counters, a 24 h line chart (hourly buckets persisted in NVS
  with the stats — a crash loses at most the current partial hour),
  latest blocks (needs the opt-in query log), one-click "allow this
  domain", diagnostics with self-test (Wi-Fi signal, upstream
  latency, heap, last list update), settings backup export/import as
  JSON (no passwords inside) and a new-version banner from GitHub
  releases (never auto-updates).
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
  the router. The v1.1.3 candidate answers the standard canary
  names (`mask.icloud.com`, `mask-h2.icloud.com`,
  `use-application-dns.net` — the Firefox DoH canary) with
  NXDOMAIN whenever its filtering DNS answers — paused or
  protection off included, any qtype, class IN only (other
  classes get REFUSED) — so Apple Private Relay and Firefox DoH
  get the signal not to bypass; that signaling does not stop a
  hard-coded encrypted resolver. The setup/recovery captive AP
  is not the filtering DNS: clients joined to it get the captive
  wildcard answer instead, canaries included. The candidate also
  serves the `resolver.arpa` zone locally (RFC 9462 DDR): it
  designates no encrypted resolver, so `resolver.arpa` and
  `_dns.resolver.arpa` get NODATA and other names under the
  zone get NXDOMAIN,
  instead of leaking upstream.
- **No DNS over IPv6 in this version.** On a dual-stack network that
  advertises an IPv6 DNS server (RDNSS/DHCPv6), devices can bypass
  the filter silently — this is a known bypass, not a bug you can
  toggle away on the board. Mitigate at the router, in order of
  preference: (1) turn off the IPv6 DNS advertisement (RDNSS /
  DHCPv6 DNS option) while keeping IPv6 itself, so devices learn
  only the IPv4 DNS (the board); (2) if the router cannot separate
  them, disable IPv6 on the LAN entirely; (3) if you must keep an
  IPv6 DNS, point it at a filtering resolver you control — the
  board cannot answer on IPv6. Check afterwards on a device that
  its DNS server list contains only the board's IPv4 address; if
  an IPv6 DNS server is still listed, part of the traffic is
  bypassing the filter.
- If the board powers off or hangs and it is the **only** DNS configured,
  the house loses name resolution ("no internet") until it comes back.
  The watchdog reboots it within ~30 s if something hangs, and you can
  configure an optional **secondary DNS** in the router as a fallback —
  see [Primary vs. secondary DNS](#primary-vs-secondary-dns) for the
  trade-off before deciding.
- Wi-Fi is **2.4 GHz only** (ESP32 limit). Power draw is ~0.5 W.

## Hardware

Any ESP32 classic or ESP32-C3 board with Wi-Fi and **4 MB flash**
(ESP32-C3 Super Mini recommended; classic ESP32 DevKit also works).
ESP32-S3 is **not supported** (never tested; no build env).
Not supported: ESP8266, ESP32-H2 (no Wi-Fi), 2 MB modules.
You need a USB **data** cable for the first flash.

## Install without compiling (pre-release)

⚠️ **v1.1.3 (r27) pre-release in its from-zero test.** Open
https://itsnotnilo.github.io/XoAds/ in Chrome/Edge on a computer,
plug the board in with a USB data cable and click "Install from
your browser". The Dec 23, 2026 smoke passed
setup/panel/blocking/OTA on an ESP32-C3 Super Mini, but the
post-smoke fixes have not been board-retested yet and the classic
board has never been hardware-tested — treat it as a pre-release.
**Do not flash v1.1.1/v1.1.2** (critical panel bug). Already
flashed one? Reflash from the site/USB; OTA cannot help, because
the panel never loads.

## First setup

1. Power the board over USB. It creates the Wi-Fi network
   **`XoAds-Setup`** (password `xoads-setup`).
2. Join it and open **http://192.168.4.1** (turn mobile data off if the
   page doesn't load). Pick your 2.4 GHz Wi-Fi, create the admin
   password (8+ characters), and save. (The SSID and the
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
trackers (Xiaomi/MIUI and Sentry are not blocked
wholesale) — the full list does **not** live inside the firmware.
The seed is **always active**, even after the full list loads: a
seedless list file cannot silently turn built-in protection off;
only the panel allowlist (or pause) excepts a seed domain.
For CNAME-cloaked aliases the allowlist exception is exact-name
only (anti-cloaking): allow the alias target itself, not its parent. On first setup the
board downloads the full list (OISD small, ~69.7k domains) by
itself from the default URL
`https://itsnotnilo.github.io/XoAds/blocklist.bin` -- a
**phone-home by default**: HTTPS to GitHub Pages on first setup
and weekly after (only over a list that came from a download; a
manually uploaded list is never silently replaced). Clear the
**Blocklist URL** in the panel to turn it off permanently and
use manual upload only. That file has been published on the site
since 2026-12-24 (69,703 domains, seed verified). To build a fresh one on a PC:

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
URL saved, a download-sourced list auto-updates once a week (without needing
6 hours of continuous uptime; repeated failures back off with a
persisted growing delay that rebooting does not reset). The builder accepts hosts,
AdGuard (`||domain^`) and plain domain lists; `--allow domain` excludes
false positives.

> Integrity note: HTTPS downloads validate the TLS certificate against
> pinned root CAs, on top of CRC32 + format/sort validation before
> activation; the old list is kept on any failure, and a host with an
> unknown CA is refused.

## Web panel (`http://xoads.local`)

Bilingual (PT/EN switch, Portuguese by default): protection state
with real pause countdown, lifetime stats, 24 h queries/blocked line
chart (real hourly buckets persisted in NVS; before NTP sync the
panel says so instead of drawing invented data), latest blocks,
update-list at the top, pause/resume (5/30 min), category switches,
collapsed Network (IP, Wi-Fi signal, latency, IPv6/Private-DNS
bypass warning) and collapsed Advanced: upstreams, optional DoH with validated
TLS (plain-UDP fallback if DoH fails — queries can leak in clear
text — or "Strict DoH (no fallback)"), blocking mode (null IP or NXDOMAIN), SafeSearch/restricted
YouTube, anti-rebinding toggle, always-allow / always-block lists,
local records (`nas.lan=192.168.1.10`, `*.lab.lan=...`), recent
queries (opt-in) with one-click allow, diagnostics + self-test,
settings backup (JSON, no passwords; import shows a summary and is
strictly validated — an old backup/config with a private
upstream, a URL containing credentials or a fragment, over-long
lists, or a public local record may be rejected, with a message
naming the field to fix), new-version banner (sees pre-releases), OTA,
logout, admin/Wi-Fi password change, reboot and factory reset.
Holding **BOOT for 5 s** (after 15 s uptime) also resets everything.
If Wi-Fi drops, the board keeps retrying forever — a slow router
after a power cut no longer strands the house — and after ~45 s it
also reopens the `XoAds-Setup` network so you
can fix it without a reset (that recovery AP closes again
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
Do not upgrade to v1.1.1/v1.1.2: those versions have the
critical panel/setup bug (the panel never loads, so there is no
OTA either). v1.1.3 (r27) is a site pre-release; boards on
v1.1.0 or older will need
one USB reflash (OTA cannot move partitions), which erases the
Wi-Fi settings, the admin password and the blocklist — export a
settings backup first, set the board up again and re-upload the
blocklist afterwards. If importing the backup is refused under
the stricter validation, the message names the field to fix.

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
The PlatformIO platform is pinned (`espressif32@9.0.0`) so everyone
builds with the same framework/toolchain versions, and both boards
build by default. Builds are **not bit-for-bit reproducible**: the
image embeds the compile date/time and toolchain paths, so two
builds of the same source at different times (or with the toolchain
installed elsewhere) produce different bytes — verify a release by
its published SHA-256, not by rebuilding and comparing hashes.

Host tests (DNS logic + Python tools, no board needed):

```bash
tools/run_host_tests.sh                          # -Wall -Wextra -Wpedantic -Werror
python3 -m unittest discover -s tests -p 'test_*.py'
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
tools/make_factory_bins.py        factory images + SHA256SUMS (transactional)
tools/check_firmware_size.py      OTA slot size gate (build hook)
tools/gzip_webui.py               panel gzip block (--check tied into host tests)
tools/run_host_tests.sh           host C++ tests (-Werror) + gzip check
tests/host_test.cpp               host tests (C++ logic)
tests/test_*.py                   host tests (Python tools)
```

## License

MIT — see [LICENSE](LICENSE). Use it, modify it, sell it: just keep the copyright notice.

> Note (r27): during a long HTTPS fetch (blocklist download/update check) strict DoH answers SERVFAIL instead of opening a second TLS session (heap); it recovers right after. Known hosts try only their provider roots; a CA rotation outside that list needs a firmware update.
