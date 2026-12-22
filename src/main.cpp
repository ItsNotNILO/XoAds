// Xô Ads — whole-home DNS ad/tracker sinkhole for ESP32 (from scratch).
// Design notes vs. a naive forwarder:
//  * Non-blocking UDP proxy: up to PENDING_SLOTS queries in flight, each with
//    a remapped upstream ID, secondary-upstream retry and a hard deadline
//    that answers SERVFAIL instead of leaving clients hanging.
//  * Full-response LRU cache with TTL ageing + negative caching.
//  * Blocked answers are synthesized locally (0.0.0.0 / :: / NODATA), and
//    upstream answers are inspected for CNAME cloaking before delivery.
//  * DNS-over-TCP on port 53 for truncated/large answers.
//  * LAN-only service + per-client rate limit (not an open resolver).
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <ESPmDNS.h>
#include <Preferences.h>
#include <Update.h>
#include <esp_task_wdt.h>
#include <esp_ota_ops.h>
#include <esp_partition.h>
#include <esp_wifi.h>
#include <driver/gpio.h>
#include "config.h"
#include "dnsutil.h"
#include "blocklist.h"
#include "logic.h"
#include "certs.h"

using namespace dnsutil;

// ---------------------------------------------------------------- config ---
struct Config {
  String ssid, wifiPass, adminHash;  // adminHash = hex sha256(salt:password), salt in NVS
  String staticIp, gateway, netmask;
  String upstream1 = DEFAULT_UPSTREAM1, upstream2 = DEFAULT_UPSTREAM2;
  bool useDoH = false;
  bool dohStrict = false;            // true: DoH failure = SERVFAIL, no UDP fallback
  String dohUrl = DEFAULT_DOH_URL;
  bool protection = true;
  uint32_t pauseUntilMs = 0;         // millis() deadline, 0 = not paused
  uint8_t blockMode = 0;             // 0 = null IP, 1 = NXDOMAIN
  bool safeSearch = false;
  uint8_t cats = 0;                  // category bitmask, all off by default
  bool rebind = true;                // anti DNS-rebinding
  bool queryLog = false;             // privacy: off unless the owner opts in
  String allowList, blockList, localRecords;  // comma / semicolon separated
  String blocklistUrl;
};
static Config cfg;
static Preferences prefs;
static bool setupMode = false;
static bool recoveryAp = false;
static String storageError;  // visible in panel status; "" = healthy
static bool dnsRunning = false;
static uint32_t apOpenedMs = 0;
static uint32_t pendingRestartMs = 0;
static bool factoryResetPending = false;  // deferred so the HTTP proxy can relay the reply
// Version marker scanned in the OTA image stream (app_desc version is a
// git hash in Arduino builds, so it cannot drive anti-downgrade).
static const char kFwMarker[] = "XOADS_FW_VERSION=" FW_VERSION ";";

// Config is persisted as ONE NVS blob (single putBytes) instead of 20
// separate keys: a power cut mid-save can no longer mix a new SSID with
// an old password. Legacy per-key config (<=1.1.0) is read once and
// migrated on the next save.
static bool blobPutStr(String& blob, const String& v) {
  if (v.length() > 1023) return false;
  blob += (char)(v.length() & 0xFF);
  blob += (char)((v.length() >> 8) & 0xFF);
  blob += v;
  return true;
}
static bool saveConfig() {
  String blob = "XCFG1";
  bool ok = blobPutStr(blob, cfg.ssid) && blobPutStr(blob, cfg.wifiPass) &&
            blobPutStr(blob, cfg.adminHash) && blobPutStr(blob, cfg.staticIp) &&
            blobPutStr(blob, cfg.gateway) && blobPutStr(blob, cfg.netmask) &&
            blobPutStr(blob, cfg.upstream1) && blobPutStr(blob, cfg.upstream2) &&
            blobPutStr(blob, cfg.dohUrl) && blobPutStr(blob, cfg.allowList) &&
            blobPutStr(blob, cfg.blockList) && blobPutStr(blob, cfg.localRecords) &&
            blobPutStr(blob, cfg.blocklistUrl);
  if (!ok) { storageError = "config field too large; not saved"; return false; }
  uint8_t flags[8] = {(uint8_t)cfg.useDoH, (uint8_t)cfg.protection, cfg.blockMode,
                      (uint8_t)cfg.safeSearch, cfg.cats, (uint8_t)cfg.rebind,
                      (uint8_t)cfg.queryLog, (uint8_t)cfg.dohStrict};
  for (int i = 0; i < 8; i++) blob += (char)flags[i];
  if (!prefs.begin("xoads", false)) {
    storageError = "NVS open failed; config not saved";
    return false;
  }
  size_t wrote = prefs.putBytes("cfgblob", blob.c_str(), blob.length());
  prefs.end();
  if (wrote != blob.length()) {
    storageError = "NVS write failed; config not saved";
    return false;
  }
  storageError = "";  // a successful save clears the visible error
  return true;
}
static bool blobGetStr(const uint8_t* buf, size_t len, size_t& pos, String& out) {
  if (pos + 2 > len) return false;
  size_t n = buf[pos] | (buf[pos + 1] << 8);
  pos += 2;
  if (n > 1023 || pos + n > len) return false;
  out = "";
  out.reserve(n);
  for (size_t i = 0; i < n; i++) out += (char)buf[pos + i];
  pos += n;
  return true;
}
static void sanitizeConfig() {
  // Anything out of range (corrupt NVS, downgrade, hand-edited backup
  // that slipped through) falls back to a safe default, loudly.
  auto cap = [](String& v, size_t maxLen) {
    if (v.length() > maxLen) { v = v.substring(0, maxLen); }
  };
  cap(cfg.ssid, 32); cap(cfg.wifiPass, 63); cap(cfg.adminHash, 160);
  cap(cfg.staticIp, 15); cap(cfg.gateway, 15); cap(cfg.netmask, 15);
  cap(cfg.dohUrl, 255); cap(cfg.blocklistUrl, 255);
  cap(cfg.allowList, 511); cap(cfg.blockList, 511); cap(cfg.localRecords, 511);
  if (!xoads::validUpstreamIPv4(cfg.upstream1.c_str())) {
    cfg.upstream1 = DEFAULT_UPSTREAM1;
    storageError = "invalid upstream1 in config; reset to default";
  }
  if (!xoads::validUpstreamIPv4(cfg.upstream2.c_str())) {
    cfg.upstream2 = DEFAULT_UPSTREAM2;
    storageError = "invalid upstream2 in config; reset to default";
  }
  if (cfg.dohUrl.length() && !xoads::validHttpsUrl(cfg.dohUrl.c_str())) {
    cfg.dohUrl = DEFAULT_DOH_URL; cfg.useDoH = false;
    storageError = "invalid DoH URL in config; DoH disabled";
  }
  if (cfg.useDoH && !cfg.dohUrl.length()) cfg.useDoH = false;
  if (cfg.blocklistUrl.length() && !xoads::validHttpsUrl(cfg.blocklistUrl.c_str())) {
    cfg.blocklistUrl = "";
    storageError = "invalid blocklist URL in config; cleared";
  }
  if (cfg.blockMode > 1) cfg.blockMode = 0;
  cfg.cats &= 0x3F;
  if (cfg.staticIp.length() &&
      (!xoads::validIPv4(cfg.staticIp.c_str()) ||
       !xoads::validIPv4(cfg.gateway.c_str()) ||
       !xoads::validNetmask(cfg.netmask.c_str()))) {
    cfg.staticIp = ""; cfg.gateway = "";
    storageError = "invalid static IP config; using DHCP";
  }
}
static void eraseLegacyKeys(bool keepSalt = false) {
  // After migration to the blob, legacy per-key values must not
  // resurrect an old config if the blob ever corrupts or the owner
  // downgrades via USB.
  static const char* kLegacy[] = {"ssid","wpass","ahash","sip","gw","mask",
      "up1","up2","doh","dohurl","prot","bmode","safes","cats","rebind",
      "qlog","allow","block","local","blurl","salt"};
  if (!prefs.begin("xoads", false)) return;
  for (const char* k : kLegacy) {
    if (keepSalt && strcmp(k, "salt") == 0) continue;
    if (prefs.isKey(k)) prefs.remove(k);
  }
  prefs.end();
}
static void loadConfig() {
  if (!prefs.begin("xoads", true)) {
    storageError = "NVS open failed; defaults in use";
    sanitizeConfig();
    return;
  }
  size_t blobLen = prefs.getBytesLength("cfgblob");
  bool loaded = false;
  if (blobLen > 5 && blobLen <= 8192) {
    static uint8_t buf[8192];
    if (prefs.getBytes("cfgblob", buf, blobLen) == blobLen &&
        memcmp(buf, "XCFG1", 5) == 0) {
      size_t pos = 5;
      loaded = blobGetStr(buf, blobLen, pos, cfg.ssid) &&
               blobGetStr(buf, blobLen, pos, cfg.wifiPass) &&
               blobGetStr(buf, blobLen, pos, cfg.adminHash) &&
               blobGetStr(buf, blobLen, pos, cfg.staticIp) &&
               blobGetStr(buf, blobLen, pos, cfg.gateway) &&
               blobGetStr(buf, blobLen, pos, cfg.netmask) &&
               blobGetStr(buf, blobLen, pos, cfg.upstream1) &&
               blobGetStr(buf, blobLen, pos, cfg.upstream2) &&
               blobGetStr(buf, blobLen, pos, cfg.dohUrl) &&
               blobGetStr(buf, blobLen, pos, cfg.allowList) &&
               blobGetStr(buf, blobLen, pos, cfg.blockList) &&
               blobGetStr(buf, blobLen, pos, cfg.localRecords) &&
               blobGetStr(buf, blobLen, pos, cfg.blocklistUrl) &&
               pos + 8 == blobLen;
      if (loaded) {
        cfg.useDoH = buf[pos]; cfg.protection = buf[pos + 1];
        cfg.blockMode = buf[pos + 2]; cfg.safeSearch = buf[pos + 3];
        cfg.cats = buf[pos + 4]; cfg.rebind = buf[pos + 5];
        cfg.queryLog = buf[pos + 6]; cfg.dohStrict = buf[pos + 7];
      }
    }
    if (!loaded) storageError = "config blob corrupt; legacy/defaults in use";
  }
  if (!loaded) {  // legacy per-key layout (<= 1.1.0) or virgin board
    cfg.ssid = prefs.getString("ssid", "");
    cfg.wifiPass = prefs.getString("wpass", "");
    cfg.adminHash = prefs.getString("ahash", "");
    cfg.staticIp = prefs.getString("sip", "");
    cfg.gateway = prefs.getString("gw", "");
    cfg.netmask = prefs.getString("mask", "255.255.255.0");
    cfg.upstream1 = prefs.getString("up1", DEFAULT_UPSTREAM1);
    cfg.upstream2 = prefs.getString("up2", DEFAULT_UPSTREAM2);
    cfg.useDoH = prefs.getBool("doh", false);
    cfg.dohUrl = prefs.getString("dohurl", DEFAULT_DOH_URL);
    cfg.protection = prefs.getBool("prot", true);
    cfg.blockMode = prefs.getUChar("bmode", 0);
    cfg.safeSearch = prefs.getBool("safes", false);
    cfg.cats = prefs.getUChar("cats", 0);
    cfg.rebind = prefs.getBool("rebind", true);
    cfg.queryLog = prefs.getBool("qlog", false);
    cfg.allowList = prefs.getString("allow", "");
    cfg.blockList = prefs.getString("block", "");
    cfg.localRecords = prefs.getString("local", "");
    cfg.blocklistUrl = prefs.getString("blurl", "");
  }
  prefs.end();
  sanitizeConfig();
  if (loaded) {
    // A legacy (pre-v2) hash still needs its salt until the first
    // successful login upgrades it — ANY number of reboots before that
    // login must keep it, or the owner is locked out forever.
    bool legacyHash = cfg.adminHash.length() &&
                      !cfg.adminHash.startsWith("v2$");
    eraseLegacyKeys(legacyHash);
  } else if (cfg.ssid.length() || cfg.adminHash.length()) {
    // Legacy layout: persist as blob now, then erase the old keys.
    // (checkPassword's legacy-hash path needs "salt" until first login,
    // so keep it when the hash is still in the old format.)
    bool legacyHash = cfg.adminHash.length() &&
                      !cfg.adminHash.startsWith("v2$");
    if (saveConfig()) eraseLegacyKeys(legacyHash);
  }
}

// ----------------------------------------------------------------- stats ---
struct Stats {
  uint64_t total = 0, blocked = 0, cached = 0, forwarded = 0, servfail = 0, dropped = 0;
};
static Stats stats;
static uint32_t bootMs = 0, lastStatsPersist = 0;

static void persistStats() {
  if (prefs.begin("xoads", false)) {
    prefs.putBytes("stats", &stats, sizeof(stats));
    prefs.end();
  }
  lastStatsPersist = millis();
}
static void loadStats() {
  if (!prefs.begin("xoads", true)) return;
  if (prefs.getBytesLength("stats") == sizeof(stats))
    prefs.getBytes("stats", &stats, sizeof(stats));
  prefs.end();
}

struct LogEntry { char domain[80]; uint8_t clientLast; bool blocked; uint32_t atSec; };
static LogEntry queryLogRing[32];
static uint8_t logHead = 0;
static void logQuery(const char* domain, IPAddress client, bool blocked) {
  if (!cfg.queryLog) return;
  LogEntry& e = queryLogRing[logHead++ % 32];
  strncpy(e.domain, domain, sizeof(e.domain) - 1); e.domain[sizeof(e.domain) - 1] = 0;
  if (strlen(domain) >= sizeof(e.domain))  // visible truncation marker
    memcpy(e.domain + sizeof(e.domain) - 4, "...", 3);
  e.clientLast = client[3]; e.blocked = blocked; e.atSec = (millis() - bootMs) / 1000;
}

// ------------------------------------------------------- seed blocklist ----
// Conservative built-in list so the device blocks the worst offenders even
// before the first blocklist download. Suffix semantics apply.
static const char* kSeed[] = {
  "doubleclick.net", "googlesyndication.com", "googleadservices.com",
  "google-analytics.com", "googletagmanager.com", "adservice.google.com",
  "connect.facebook.net", "ads.facebook.com", "an.facebook.com",
  "ads.twitter.com", "analytics.twitter.com", "ads.linkedin.com",
  "amazon-adsystem.com", "adsystem.amazon.com", "scorecardresearch.com",
  "quantserve.com", "outbrain.com", "taboola.com", "criteo.com",
  "criteo.net", "adnxs.com", "rubiconproject.com", "pubmatic.com",
  "openx.net", "smartadserver.com", "adform.net", "advertising.com",
  "moatads.com", "adsrvr.org", "casalemedia.com", "yieldmo.com",
  "teads.tv", "spotxchange.com", "serving-sys.com", "fls.doubleclick.net",
  "pagead2.googlesyndication.com", "tpc.googlesyndication.com",
  "www.googleadservices.com", "partner.googleadservices.com",
  "app-measurement.com", "firebase-settings.crashlytics.com",
  "settings.crashlytics.com", "e.crashlytics.com",
  "hotjar.com", "fullstory.com", "mixpanel.com", "segment.io",
  "amplitude.com", "branch.io", "appsflyer.com", "adjust.com",
  "kochava.com", "onesignal.com", "pushwoosh.com", "clarity.ms",
  "bat.bing.com", "ads.microsoft.com", "adservice.microsoft.com",
  "telemetry.microsoft.com", "vortex.data.microsoft.com",
  "samsungads.com", "smetrics.samsung.com", "ads.samsung.com",
  "lgsmartad.com", "lgappstv.com", "robonet.lge.com",
  "tracking.intl.miui.com", "data.mistat.xiaomi.com",
  "ads.tiktok.com", "analytics.tiktok.com", "log.tiktokv.com",
  "ads.pinterest.com", "ct.pinterest.com", "ads.reddit.com",
  "events.reddit.com", "ads.snapchat.com", "tr.snapchat.com",
};

// ------------------------------------------------------------ list match ---
// Entry matching without allocating a String per entry per query (heap
// churn + silent empty-string failure under memory pressure).
static bool entrySuffixMatch(const char* domain, const char* entry, size_t elen) {
  size_t dl = strlen(domain);
  if (!elen || dl < elen) return false;
  if (strncasecmp(domain + dl - elen, entry, elen) != 0) return false;
  return dl == elen || domain[dl - elen - 1] == '.';
}
static bool listMatch(const String& list, const char* domain) {
  const char* p = list.c_str();
  while (*p) {
    while (*p == ',' || *p == ' ' || *p == '\t') p++;
    const char* start = p;
    while (*p && *p != ',') p++;
    const char* end = p;
    while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
    if (end > start && entrySuffixMatch(domain, start, (size_t)(end - start)))
      return true;
  }
  return false;
}
static bool listExactMatch(const String& list, const char* domain) {
  const char* p = list.c_str();
  size_t dl = strlen(domain);
  while (*p) {
    while (*p == ',' || *p == ' ' || *p == '\t') p++;
    const char* start = p;
    while (*p && *p != ',') p++;
    const char* end = p;
    while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
    if ((size_t)(end - start) == dl && strncasecmp(start, domain, dl) == 0)
      return true;
  }
  return false;
}
static bool domainBlockedNoAllow(const char* domain) {
  if (listMatch(cfg.blockList, domain)) return true;
  if (xoads::categoryMatch(domain, cfg.cats)) return true;
  // Seed is the pre-upload fallback only: once a blocklist is loaded
  // it governs (the builder merges the seed into every .bin, so
  // --allow/@@ removing a seed entry actually takes effect).
  if (!gBlocklist.count())
    for (const char* s : kSeed) if (suffixMatch(domain, s)) return true;
  return gBlocklist.containsDomain(domain);
}
static bool isBlocked(const char* domain) {
  if (listMatch(cfg.allowList, domain)) return false;   // allowlist wins
  return domainBlockedNoAllow(domain);
}
static bool safeSearchActive() {
  return cfg.safeSearch || (cfg.cats & xoads::CAT_ADULT);
}
static bool protectionActive() {
  return cfg.protection && (cfg.pauseUntilMs == 0 || (int32_t)(millis() - cfg.pauseUntilMs) >= 0);
}

// ----------------------------------------------------------------- cache ---
struct CacheEntry {
  uint64_t key = 0, key2 = 0;  // second hash: a 64-bit collision alone
                               // must not serve another name's answer
  uint32_t expiryMs = 0, storedMs = 0, lastUseMs = 0;
  uint16_t len = 0;
  uint8_t data[CACHE_MAX_PACKET];
};
static CacheEntry cache[CACHE_ENTRIES];

static uint64_t cacheKey(const char* qname, uint16_t qtype, uint16_t qclass,
                         uint16_t flags, bool dnssecOk) {
  // CD (checking disabled) and DO (DNSSEC OK) change what a correct
  // answer looks like: never serve one client's variant to another.
  uint64_t h = fnv1a64(qname);
  return h ^ (uint64_t(qtype) << 32) ^ qclass ^
         (uint64_t(flags & 0x0010) << 16) ^ (dnssecOk ? 0xD05ECULL : 0) ^
         0x9E3779B97F4A7C15ULL;
}
static uint64_t cacheKey2(const char* qname) {
  return fnv1a64(qname) ^ 0xC70F6907ULL;
}
static void cacheClear() {
  for (auto& e : cache) { e.key = 0; e.key2 = 0; e.len = 0; }
}
// Walk answer/authority/additional RRs; optionally age TTLs, return min TTL.
static uint32_t gSoaTtl = 0;  // set by walkRRs for negative caching
static uint32_t walkRRs(uint8_t* pkt, size_t len, uint32_t ageSec, bool applyAge) {
  uint32_t minTtl = 0xFFFFFFFF;
  gSoaTtl = 0;
  size_t pos = 12;
  uint32_t qd = get16(pkt + 4);
  for (uint32_t i = 0; i < qd; i++) {
    int n = skipName(pkt, len, pos);
    if (n < 0 || (size_t)n + 4 > len) return 0;
    pos = n + 4;
  }
  uint32_t total = (uint32_t)get16(pkt + 6) + get16(pkt + 8) + get16(pkt + 10);
  for (uint32_t i = 0; i < total; i++) {
    int n = skipName(pkt, len, pos);
    if (n < 0 || (size_t)n + 10 > len) return 0;
    pos = n;
    uint16_t type = get16(pkt + pos);
    uint32_t ttl = get32(pkt + pos + 4);
    uint16_t rdlen = get16(pkt + pos + 8);
    if (pos + 10 + rdlen > len) return 0;
    if (type != 41) {  // not OPT
      if (ttl < minTtl) minTtl = ttl;
      if (applyAge) put32(pkt + pos + 4, ttl > ageSec ? ttl - ageSec : 0);
      if (type == 6 && rdlen >= 22) {  // SOA negative TTL = min(TTL, MINIMUM)
        uint32_t minimum = get32(pkt + pos + 10 + rdlen - 4);
        gSoaTtl = ttl < minimum ? ttl : minimum;
      }
    }
    pos += 10 + rdlen;
  }
  return minTtl == 0xFFFFFFFF ? 0 : minTtl;
}
static bool cacheGet(uint64_t key, uint64_t key2, uint16_t clientId,
                     uint8_t* out, size_t& outLen) {
  uint32_t now = millis();
  for (auto& e : cache) {
    if (e.key != key || e.key2 != key2 || !e.len) continue;
    if ((int32_t)(now - e.expiryMs) >= 0) { e.len = 0; e.key = 0; return false; }
    memcpy(out, e.data, e.len);
    outLen = e.len;
    put16(out, clientId);
    walkRRs(out, outLen, (now - e.storedMs) / 1000, true);
    e.lastUseMs = now;
    return true;
  }
  return false;
}
static void cachePut(uint64_t key, uint64_t key2, const uint8_t* pkt, size_t len) {
  if (len > CACHE_MAX_PACKET || len < 12) return;
  uint8_t tmp[CACHE_MAX_PACKET];
  memcpy(tmp, pkt, len);
  uint32_t minTtl = walkRRs(tmp, len, 0, false);
  // Errors (SERVFAIL/REFUSED/...) and truncated answers are never cached;
  // NXDOMAIN/NODATA get a short negative TTL (see logic.h cacheTtlSeconds).
  uint32_t ttl = xoads::cacheTtlSeconds(get16(tmp + 2), get16(tmp + 6), minTtl, gSoaTtl);
  if (ttl == 0) return;
  // Exact key first (a hole before the existing entry must not create a
  // duplicate that keeps serving the stale copy), then empty, then LRU.
  CacheEntry* victim = nullptr;
  for (auto& e : cache) if (e.key == key && e.key2 == key2 && e.len) { victim = &e; break; }
  if (!victim) for (auto& e : cache) if (!e.len) { victim = &e; break; }
  if (!victim) {
    victim = &cache[0];
    for (auto& e : cache) if (e.lastUseMs < victim->lastUseMs) victim = &e;
  }
  victim->key = key; victim->key2 = key2;
  victim->len = len;
  victim->storedMs = victim->lastUseMs = millis();
  victim->expiryMs = victim->storedMs + ttl * 1000UL;
  memcpy(victim->data, pkt, len);
  put16(victim->data, 0);
}

// --------------------------------------------------------- DNS synthesis ---
// Build a response from the query: header + question + optional one answer.
static size_t buildResponse(const uint8_t* q, size_t qlen, uint8_t* out, size_t outSize,
                            uint16_t rcode, const uint8_t* rdata, uint16_t rdlen,
                            uint16_t answerType, uint32_t ttl, bool truncated = false) {
  int qend = skipName(q, qlen, 12);
  if (qend < 0 || (size_t)qend + 4 > qlen) return 0;
  size_t questionLen = (qend + 4) - 12;
  size_t need = 12 + questionLen + (rdata ? 12 + rdlen : 0);
  if (need > outSize) return 0;
  memcpy(out, q, 12 + questionLen);
  uint16_t flags = 0x8180 | (get16(q + 2) & 0x0100) | rcode | (truncated ? 0x0200 : 0);
  put16(out + 2, flags);
  put16(out + 4, 1);
  put16(out + 6, rdata ? 1 : 0);
  put16(out + 8, 0);
  put16(out + 10, 0);
  size_t pos = 12 + questionLen;
  if (rdata) {
    put16(out + pos, 0xC00C);            // name pointer to question
    put16(out + pos + 2, answerType);
    put16(out + pos + 4, 1);             // IN
    put32(out + pos + 6, ttl);
    put16(out + pos + 10, rdlen);
    memcpy(out + pos + 12, rdata, rdlen);
    pos += 12 + rdlen;
  }
  return pos;
}
static size_t blockedResponse(const uint8_t* q, size_t qlen, uint16_t qtype,
                              uint8_t* out, size_t outSize) {
  if (cfg.blockMode == 1)
    return buildResponse(q, qlen, out, outSize, 3, nullptr, 0, 0, 0);  // NXDOMAIN
  if (qtype == 1) { static const uint8_t z[4] = {0, 0, 0, 0};
    return buildResponse(q, qlen, out, outSize, 0, z, 4, 1, BLOCK_TTL); }
  if (qtype == 28) { static const uint8_t z[16] = {0};
    return buildResponse(q, qlen, out, outSize, 0, z, 16, 28, BLOCK_TTL); }
  return buildResponse(q, qlen, out, outSize, 0, nullptr, 0, 0, 0);    // NODATA
}
// SafeSearch / YouTube Restricted via CNAME: only the real search/video
// hosts are rewritten (xoads::safeSearchTarget in logic.h) — never
// mail.google.com, drive.google.com or the target hosts themselves.
// Truncated (TC) answer: tells a UDP client to retry over TCP instead of
// silently dropping or mangling an oversized response.
static size_t truncatedResponse(const uint8_t* q, size_t qlen, uint8_t* out,
                                size_t outSize) {
  return buildResponse(q, qlen, out, outSize, 0, nullptr, 0, 0, 0, true);
}
// Local records: "nas.lan=192.168.1.10;*.lab.lan=192.168.1.20"
static bool localRecordIp(const char* qname, IPAddress& ip, bool* exact = nullptr) {
  if (exact) *exact = false;
  const char* p = cfg.localRecords.c_str();
  while (*p) {
    while (*p == ';' || *p == ' ' || *p == '\t') p++;
    const char* start = p;
    while (*p && *p != ';') p++;
    const char* end = p;
    const char* eq = nullptr;
    for (const char* q = start; q < end; q++) if (*q == '=') { eq = q; break; }
    if (!eq || eq == start) continue;
    const char* nameEnd = eq;
    while (nameEnd > start && (nameEnd[-1] == ' ' || nameEnd[-1] == '\t')) nameEnd--;
    const char* addr = eq + 1;
    while (addr < end && (*addr == ' ' || *addr == '\t')) addr++;
    while (end > addr && (end[-1] == ' ' || end[-1] == '\t')) end--;
    char addrBuf[16];
    if ((size_t)(end - addr) >= sizeof(addrBuf)) continue;
    memcpy(addrBuf, addr, (size_t)(end - addr));
    addrBuf[end - addr] = 0;
    bool wildcard = nameEnd - start > 2 && start[0] == '*' && start[1] == '.';
    bool match = false, isExact = false;
    if (wildcard) {
      match = entrySuffixMatch(qname, start + 2, (size_t)(nameEnd - start - 2)) &&
              strlen(qname) != (size_t)(nameEnd - start - 2);
    } else if ((size_t)(nameEnd - start) == strlen(qname) &&
               strncasecmp(start, qname, (size_t)(nameEnd - start)) == 0) {
      match = true; isExact = true;
    }
    if (match && ip.fromString(addrBuf)) {
      if (exact) *exact = isExact;
      return true;
    }
  }
  return false;
}
// Names that must never leak to a public upstream: single-label, .lan,
// .local, .home, .internal, .intranet, .corp.
static bool isInternalName(const char* qname) {
  if (!strchr(qname, '.')) return true;
  // .in-addr.arpa/.ip6.arpa are reverse lookups (LAN PTR must not leak);
  // other .arpa names are public and forwarded normally.
  static const char* kSuffixes[] = {".lan", ".local", ".home", ".internal",
                                    ".intranet", ".corp", ".localhost",
                                    ".onion", ".test", ".invalid",
                                    ".in-addr.arpa", ".ip6.arpa", ".home.arpa"};
  size_t dl = strlen(qname);
  for (const char* suf : kSuffixes) {
    size_t sl = strlen(suf);
    if (dl > sl && strcmp(qname + dl - sl, suf) == 0) return true;
  }
  return false;
}
// CNAME/SVCB cloaking: tracker hides behind first-party alias. Inspect
// every alias target in the answer (all sections), fail closed on
// malformed packets. Allowlist exception is EXACT-name only: allowing
// example.com must not bless tracker.example.com aliases or private
// answers for arbitrary subdomains.
static bool aliasFlagged(const char* target, void* ctx) {
  (void)ctx;
  if (listExactMatch(cfg.allowList, target)) return false;
  return domainBlockedNoAllow(target);
}
static bool answerIsBad(uint8_t* pkt, size_t len, const char* qname) {
  if (!protectionActive()) return false;
  if (xoads::answerHasFlaggedAlias(pkt, len, aliasFlagged, nullptr)) return true;
  if (cfg.rebind && !listExactMatch(cfg.allowList, qname)) {
    IPAddress localIp;
    bool exactLocal = false;
    bool hasLocal = localRecordIp(qname, localIp, &exactLocal);
    if (!(hasLocal && exactLocal) && xoads::answerHasPrivateAddress(pkt, len))
      return true;
  }
  return false;
}

// ------------------------------------------------------------- DNS proxy ---
static WiFiUDP dnsUdp, upstreamUdp;
static WiFiServer dnsTcp(53);

struct Waiter { IPAddress client; uint16_t port = 0, id = 0; bool used = false; };
struct Pending {
  bool active = false;
  IPAddress client; uint16_t clientPort = 0, clientId = 0, upstreamId = 0;
  uint32_t sentMs = 0; uint8_t tries = 0;
  uint16_t qlen = 0; uint8_t query[PENDING_MAX_PACKET];
  char qname[128]; char qnameCase[128];
  uint16_t qtype = 0, qclass = 1, qflags = 0;
  uint16_t udpLimit = 512;
  bool dnssecOk = false, hasEcs = false;
  uint32_t ecsHash = 0;
  Waiter waiters[3];  // coalesced identical queries from other clients
};
static Pending pending[PENDING_SLOTS];
static bool inSyncForward = false;  // recursion guard for DNS polling
static int pollDnsUdp();
static int pollUpstream();
static void pollPendingTimeouts();
static void pollDnsTcp();

static bool isLanIp(IPAddress ip) {
  if (ip[0] == 127) return true;  // loopback
  // Setup/recovery AP subnet is always served (portal clients).
  if (ip[0] == 192 && ip[1] == 168 && ip[2] == 4) return true;
  IPAddress local = WiFi.localIP();
  IPAddress mask = WiFi.subnetMask();
  if (local != IPAddress(0, 0, 0, 0) && mask != IPAddress(0, 0, 0, 0)) {
    // Real LAN = our own subnet, not all of RFC1918 (a routed guest
    // VLAN must not reach DNS/panel). CGNAT is ISP space, never served.
    for (int i = 0; i < 4; i++)
      if ((ip[i] & mask[i]) != (local[i] & mask[i])) return false;
    return true;
  }
  // Pre-connect fallback: RFC1918 + link-local only.
  return ip[0] == 10 || (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) ||
         (ip[0] == 192 && ip[1] == 168) || (ip[0] == 169 && ip[1] == 254);
}
// Token-bucket rate limits: per client + a global ceiling so rotating
// spoofed source IPs cannot bypass the per-client cap or amplify.
static xoads::TokenBucket rateBuckets[64];
static xoads::TokenBucket tcpBuckets[32];  // TCP must not drain the UDP saldo
static xoads::TokenBucket globalBucket;
static xoads::TokenBucket* bucketSlot(xoads::TokenBucket* table, int n,
                                      uint32_t key) {
  xoads::TokenBucket* slot = nullptr;
  for (int i = 0; i < n; i++) if (table[i].ip == key) return &table[i];
  slot = &table[0];
  for (int i = 0; i < n; i++) {
    if (table[i].ip == 0) { slot = &table[i]; break; }
    if (table[i].lastUseMs < slot->lastUseMs) slot = &table[i];
  }
  slot->ip = key; slot->tokensMilli = 0; slot->lastMs = 0;
  return slot;
}
static bool rateOk(IPAddress ip, uint32_t ratePerSec = RATE_LIMIT_QPS,
                   bool tcp = false) {
  uint32_t now = millis();
  xoads::TokenBucket* slot = tcp ? bucketSlot(tcpBuckets, 32, (uint32_t)ip)
                                 : bucketSlot(rateBuckets, 64, (uint32_t)ip);
  // Per-client first (peek on a copy): a denied client must not consume
  // the global budget, and the global cap still stops spoof rotation.
  xoads::TokenBucket probe = *slot;
  if (!xoads::bucketAllow(probe, now, ratePerSec)) return false;
  if (!xoads::bucketAllow(globalBucket, now, RATE_LIMIT_GLOBAL_QPS))
    return false;
  *slot = probe;
  return true;
}

static void sendUdp(IPAddress ip, uint16_t port, const uint8_t* pkt, size_t len) {
  dnsUdp.beginPacket(ip, port);
  dnsUdp.write(pkt, len);
  dnsUdp.endPacket();
}
static uint32_t upstreamBadUntilMs = 0;  // primary marked bad after retry
static bool forwardUdp(Pending& p, const String& upstream) {
  IPAddress ip;
  if (!ip.fromString(upstream)) return false;
  uint8_t buf[MAX_PACKET];
  memcpy(buf, p.query, p.qlen);
  put16(buf, p.upstreamId);
  upstreamUdp.beginPacket(ip, 53);
  upstreamUdp.write(buf, p.qlen);
  return upstreamUdp.endPacket() == 1;
}

static void applyRootCAs(WiFiClientSecure& client) {
  // Validated TLS against pinned roots (see certs.h). Unknown CAs fail
  // closed; there is deliberately no setInsecure() fallback.
  client.setCACert(kRootCAs);
}
// DoH upstream (optional, synchronous RFC 8484 POST, 1.5 s ceiling).
// On any failure the caller falls back to plain UDP upstreams instead
// of SERVFAIL-ing the whole house (e.g. NTP dead -> TLS time invalid).
static size_t forwardDoH(const uint8_t* q, size_t qlen, uint8_t* out, size_t outSize) {
  // Persistent client + HTTP reuse: a fresh TLS handshake per query
  // cost 150-600 ms and froze DNS; keep-alive drops it to ~1 RTT.
  static WiFiClientSecure client;
  static HTTPClient http;
  static String lastUrl;
  if (lastUrl != cfg.dohUrl) { http.end(); client.stop(); lastUrl = cfg.dohUrl; }
  applyRootCAs(client);
  client.setTimeout(2);
  if (!http.begin(client, cfg.dohUrl)) return 0;
  http.setReuse(true);
  http.addHeader("Content-Type", "application/dns-message");
  http.addHeader("Accept", "application/dns-message");
  http.setTimeout(1200);  // bounded stall; strict mode decides fallback
  http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
  int code = http.POST((uint8_t*)q, qlen);
  size_t n = 0;
  if (code == 200) {
    int len = http.getSize();
    if (len > (int)outSize) n = outSize + 1;  // oversized sentinel
    else if (len > 0) n = http.getStreamPtr()->readBytes(out, len);
    else if (len < 0) {  // chunked: bounded read
      WiFiClient* stream = http.getStreamPtr();
      uint32_t deadline = millis() + 1500;
      while (n < outSize && stream->connected() &&
             (int32_t)(millis() - deadline) < 0) {
        pollDnsUdp(); pollUpstream(); pollPendingTimeouts();
        int avail = stream->available();
        if (!avail) { delay(2); continue; }
        int r = stream->read(out + n, min(avail, (int)(outSize - n)));
        if (r <= 0) break;
        n += r;
      }
      if (stream->available() > 0) n = outSize + 1;
    }
  }
  http.end();  // setReuse(true): connection stays open for next query
  if (code != 200) client.stop();
  return n;
}
// EDNS inspection: DO bit and ECS option presence; also validates that
// additional records are at most one OPT.
static bool queryEdns(const uint8_t* q, size_t len, bool* dnssecOk, bool* hasEcs,
                      uint32_t* ecsHash = nullptr) {
  *dnssecOk = false; *hasEcs = false;
  if (ecsHash) *ecsHash = 0;
  size_t pos = 12;
  int n = skipName(q, len, pos);
  if (n < 0 || (size_t)n + 4 > len) return false;
  pos = (size_t)n + 4;
  uint32_t total = (uint32_t)get16(q + 6) + get16(q + 8) + get16(q + 10);
  if (get16(q + 6) || get16(q + 8)) return false;  // answers in a query
  if (total > 1) return false;  // at most one OPT, nothing else
  for (uint32_t i = 0; i < total; i++) {
    int m = skipName(q, len, pos);
    if (m < 0 || (size_t)m + 10 > len) return false;
    pos = (size_t)m;
    uint16_t type = get16(q + pos), rdlen = get16(q + pos + 8);
    if (pos + 10 + rdlen > len) return false;
    if (type != 41) return false;  // only OPT belongs in a query
    if (((get32(q + pos + 4) >> 16) & 0xFF) != 0) return false;  // EDNS v0 only
    *dnssecOk = (get32(q + pos + 4) & 0x8000) != 0;
    size_t opt = pos + 10, limit = opt + rdlen;
    while (opt + 4 <= limit) {
      uint16_t code = get16(q + opt), olen = get16(q + opt + 2);
      if (opt + 4 + olen > limit) return false;
      if (code == 8) {  // EDNS Client Subnet: hash the VALUE, not just presence
        *hasEcs = true;
        if (ecsHash)
          *ecsHash = (uint32_t)fnv1a64((const char*)q + opt + 4, olen);
      }
      opt += 4 + olen;
    }
    if (opt != limit) return false;  // dangling option bytes
    pos += 10 + rdlen;
  }
  return pos == len;  // no trailing garbage in the query either
}

// Synchronous TCP forwarding with failover to the secondary upstream.
static int forwardTcpSync(const uint8_t* q, size_t qlen, uint8_t* out,
                          size_t outSize, uint16_t clientId,
                          const char* qname, uint16_t qtype, uint16_t qclass) {
  for (int attempt = 0; attempt < 2; attempt++) {
    IPAddress up;
    if (!up.fromString(attempt ? cfg.upstream2 : cfg.upstream1)) continue;
    WiFiClient c;
    c.setTimeout(1);
    if (!c.connect(up, 53)) continue;
    uint8_t lenBuf[2] = {(uint8_t)(qlen >> 8), (uint8_t)qlen};
    c.write(lenBuf, 2); c.write(q, qlen);
    uint32_t deadline = millis() + 900;
    while (c.available() < 2 && (int32_t)(millis() - deadline) < 0) {
      // Keep UDP DNS alive while waiting on the TCP upstream.
      pollDnsUdp(); pollUpstream(); pollPendingTimeouts();
      delay(1);
    }
    if (c.available() < 2) { c.stop(); continue; }
    size_t rlen = (c.read() << 8) | c.read();
    if (rlen < 12 || rlen > outSize) { c.stop(); continue; }
    size_t got = c.readBytes(out, rlen);
    c.stop();
    if (got == rlen &&
        xoads::responseMatchesQuery(out, got, clientId, qname, qtype, qclass) &&
        xoads::validResponsePacket(out, got) &&
        xoads::answerInBailiwick(out, got, qname))
      return (int)got;
  }
  return 0;
}

// Returns response length if answered locally, 0 if forwarded async,
// -1 if dropped. `tcp` forces synchronous handling.
static int handleQuery(uint8_t* q, size_t qlen, IPAddress client, uint16_t clientPort,
                       uint8_t* out, size_t outSize, bool tcp) {
  uint16_t qflags = qlen >= 12 ? get16(q + 2) : 0;
  if (qlen < 12 || (qflags & 0x8000) || (qflags & 0x7800) || get16(q + 4) != 1)
    return -1;  // not a standard query
  char qname[256], qnameCase[256];
  int qend = parseName(q, qlen, 12, qname, sizeof(qname));
  parseNameCase(q, qlen, 12, qnameCase, sizeof(qnameCase));
  if (qend < 0 || (size_t)qend + 4 > qlen) return -1;
  uint16_t qtype = get16(q + qend), qclass = get16(q + qend + 2);
  if (qclass != 1) return buildResponse(q, qlen, out, outSize, 5, nullptr, 0, 0, 0);
  bool dnssecOk = false, hasEcs = false;
  uint32_t ecsHash = 0;
  if (!queryEdns(q, qlen, &dnssecOk, &hasEcs, &ecsHash)) return -1;
  uint16_t clientId = get16(q);
  stats.total++;

  IPAddress localIp;
  bool hasLocal = localRecordIp(qname, localIp);
  if (hasLocal) {
    logQuery(qname, client, false);
    if (qtype == 1) {
      uint8_t rdata[4] = {localIp[0], localIp[1], localIp[2], localIp[3]};
      return buildResponse(q, qlen, out, outSize, 0, rdata, 4, 1, 60);
    }
    // Local name, other type: NODATA here, never leak to upstream.
    return buildResponse(q, qlen, out, outSize, 0, nullptr, 0, 0, 0);
  }
  if (isInternalName(qname)) {
    logQuery(qname, client, false);
    return buildResponse(q, qlen, out, outSize, 3, nullptr, 0, 0, 0);  // NXDOMAIN
  }
  if (protectionActive() && isBlocked(qname)) {
    stats.blocked++;
    logQuery(qname, client, true);
    return blockedResponse(q, qlen, qtype, out, outSize);
  }
  // Pause means pause: blocking, categories, SafeSearch and rebinding
  // protection all stop together (documented in the READMEs).
  if (protectionActive() && safeSearchActive() &&
      (qtype == 1 || qtype == 28 || qtype == 64 || qtype == 65)) {
    if (const char* target = xoads::safeSearchTarget(qname)) {
      if (qtype == 64 || qtype == 65)
        // HTTPS/SVCB hints would let the browser connect directly,
        // bypassing the CNAME rewrite: answer NODATA for these types.
        return buildResponse(q, qlen, out, outSize, 0, nullptr, 0, 0, 0);
      uint8_t rdata[128];
      size_t rl = encodeName(target, rdata, sizeof(rdata));
      if (rl) return buildResponse(q, qlen, out, outSize, 0, rdata, rl, 5, 300);
    }
  }
  uint64_t key = cacheKey(qname, qtype, qclass, qflags, dnssecOk);
  uint64_t key2 = cacheKey2(qname);
  size_t cachedLen = 0;
  if (!hasEcs && cacheGet(key, key2, clientId, out, cachedLen)) {
    // Vetted cache: entries are only stored after cloaking/rebinding
    // inspection, and config/list/category changes clear the cache, so
    // a hit does not repay the full inspection.
    stats.cached++;
    logQuery(qname, client, false);
    return (int)cachedLen;
  }
  stats.forwarded++;

  if (cfg.useDoH && inSyncForward && cfg.dohStrict) {
    // Nested query while a TCP forward is in flight: strict mode must
    // never leak it over plain UDP (documented promise).
    stats.servfail++;
    return buildResponse(q, qlen, out, outSize, 2, nullptr, 0, 0, 0);
  }
  if (cfg.useDoH && !inSyncForward) {
    size_t n = forwardDoH(q, qlen, out, outSize);
    if (n > outSize)
      return tcp ? buildResponse(q, qlen, out, outSize, 2, nullptr, 0, 0, 0)
                 : truncatedResponse(q, qlen, out, outSize);
    if (n >= 12 && (!xoads::responseMatchesQuery(out, n, clientId, qname, qtype, qclass) ||
                    !xoads::validResponsePacket(out, n) ||
                    !xoads::answerInBailiwick(out, n, qname)))
      n = 0;
    if (n >= 12) {
      if (!tcp && n > xoads::clientUdpLimit(q, qlen))
        return truncatedResponse(q, qlen, out, outSize);
      if (answerIsBad(out, n, qname)) {
        stats.blocked++;
        logQuery(qname, client, true);
        return blockedResponse(q, qlen, qtype, out, outSize);
      }
      if (!hasEcs) cachePut(key, key2, out, n);
      logQuery(qname, client, false);
      return (int)n;
    }
    if (cfg.dohStrict) {
      // Privacy-first: never leak the query over plain UDP.
      stats.servfail++;
      logQuery(qname, client, false);
      return buildResponse(q, qlen, out, outSize, 2, nullptr, 0, 0, 0);
    }
    // DoH failed (TLS/NTP/provider): fall back to UDP upstreams rather
    // than taking the house offline. Documented; strict mode disables.
    Serial.println("DoH falhou; usando upstream UDP nesta consulta.");
  }
  if (tcp) {
    inSyncForward = true;
    int n = forwardTcpSync(q, qlen, out, outSize, clientId, qname, qtype, qclass);
    inSyncForward = false;
    if (n >= 12) {
      if (answerIsBad(out, n, qname)) {
        stats.blocked++;
        logQuery(qname, client, true);
        return blockedResponse(q, qlen, qtype, out, outSize);
      }
      if (!hasEcs) cachePut(key, key2, out, n);
      logQuery(qname, client, false);
      return n;
    }
    stats.servfail++;
    logQuery(qname, client, false);
    return buildResponse(q, qlen, out, outSize, 2, nullptr, 0, 0, 0);
  }
  if (qlen > PENDING_MAX_PACKET || strlen(qname) >= sizeof(Pending::qname))
    return truncatedResponse(q, qlen, out, outSize);  // retry over TCP
  // Coalesce identical in-flight queries; cap slots per client so one
  // noisy/broken device cannot starve the house.
  uint16_t udpLimit = (uint16_t)xoads::clientUdpLimit(q, qlen);
  int mine = 0;
  for (auto& p : pending) {
    if (!p.active) continue;
    if (p.client == client) mine++;
    for (auto& w : p.waiters) if (w.used && w.client == client) mine++;
  }
  if (mine >= PENDING_PER_CLIENT) {
    // Fast SERVFAIL beats a silent drop (client retries immediately
    // instead of waiting out its timeout behind a NAT-shared IP).
    stats.servfail++;
    return buildResponse(q, qlen, out, outSize, 2, nullptr, 0, 0, 0);
  }
  for (auto& p : pending) {
    if (!p.active) continue;
    // Coalesce only truly identical queries: CD/DO/ECS/EDNS limit and
    // 0x20 case must all match, or the waiter gets a wrong-flavored
    // answer (validation downgrade, shared ECS localization, >512 B
    // without TC, broken case randomization).
    if (p.qtype == qtype && p.qclass == qclass &&
        strcmp(p.qname, qname) == 0 &&
        strcmp(p.qnameCase, qnameCase) == 0 &&
        (p.qflags & 0x0010) == (qflags & 0x0010) &&
        p.dnssecOk == dnssecOk && p.hasEcs == hasEcs && p.ecsHash == ecsHash &&
        p.udpLimit == udpLimit) {
      for (auto& w : p.waiters) {
        if (!w.used) {
          w.used = true; w.client = client; w.port = clientPort; w.id = clientId;
          return 0;
        }
      }
    }
  }
  for (auto& p : pending) {
    if (p.active) continue;
    p.active = true;
    p.client = client; p.clientPort = clientPort; p.clientId = clientId;
    p.upstreamId = (uint16_t)esp_random();
    p.sentMs = millis(); p.tries = 1;
    p.qlen = qlen;
    memcpy(p.query, q, p.qlen);
    strncpy(p.qname, qname, sizeof(p.qname) - 1); p.qname[sizeof(p.qname) - 1] = 0;
    strncpy(p.qnameCase, qnameCase, sizeof(p.qnameCase) - 1);
    p.qnameCase[sizeof(p.qnameCase) - 1] = 0;
    p.qtype = qtype; p.qclass = qclass; p.qflags = qflags;
    p.udpLimit = udpLimit;
    p.dnssecOk = dnssecOk; p.hasEcs = hasEcs; p.ecsHash = ecsHash;
    for (auto& w : p.waiters) w.used = false;
    bool primaryBad = upstreamBadUntilMs &&
                      (int32_t)(millis() - upstreamBadUntilMs) < 0;
    if (primaryBad) {
      p.tries = 2;  // already on the secondary; deadline still applies
      if (!forwardUdp(p, cfg.upstream2)) forwardUdp(p, cfg.upstream1);
    } else if (!forwardUdp(p, cfg.upstream1)) {
      forwardUdp(p, cfg.upstream2);
    }
    return 0;
  }
  stats.servfail++;
  return buildResponse(q, qlen, out, outSize, 2, nullptr, 0, 0, 0);
}

static void answerPending(Pending& p, const uint8_t* pkt, size_t len, bool isSynth) {
  // pkt is a full response (upstream or synthesized from p.query).
  static uint8_t buf[MAX_PACKET];
  if (len > sizeof(buf)) return;
  memcpy(buf, pkt, len);
  put16(buf, p.clientId);
  sendUdp(p.client, p.clientPort, buf, len);
  for (auto& w : p.waiters) {
    if (!w.used) continue;
    put16(buf, w.id);
    sendUdp(w.client, w.port, buf, len);
  }
  (void)isSynth;
}
static int pollUpstream() {
  int handled = 0;
  for (int iter = 0; iter < 8; iter++) {
  int len = upstreamUdp.parsePacket();
  if (len <= 0) break;
  handled++;
  if (len < 12) { upstreamUdp.clear(); continue; }  // never wedge the socket
  if (upstreamUdp.remotePort() != 53) { upstreamUdp.clear(); continue; }
  IPAddress src = upstreamUdp.remoteIP();
  IPAddress up1, up2;
  up1.fromString(cfg.upstream1); up2.fromString(cfg.upstream2);
  if (src != up1 && src != up2) { upstreamUdp.clear(); continue; }
  static uint8_t buf[MAX_PACKET];
  bool oversized = len > (int)sizeof(buf);
  len = upstreamUdp.read(buf, min(len, (int)sizeof(buf)));
  if (len < 12) continue;
  uint16_t id = get16(buf);
  for (auto& p : pending) {
    if (!p.active || p.upstreamId != id) continue;
    if (!xoads::responseMatchesQuery(buf, len, id, p.qname, p.qtype, p.qclass) ||
        !xoads::answerInBailiwick(buf, len, p.qname))
      continue;
    p.active = false;
    uint8_t out[600];
    if (oversized || !xoads::validResponsePacket(buf, len) ||
        (size_t)len > xoads::clientUdpLimit(p.query, p.qlen)) {
      size_t n = truncatedResponse(p.query, p.qlen, out, sizeof(out));
      if (n) answerPending(p, out, n, true);
      break;
    }
    if (answerIsBad(buf, len, p.qname)) {
      stats.blocked++;
      logQuery(p.qname, p.client, true);
      size_t n = blockedResponse(p.query, p.qlen, p.qtype, out, sizeof(out));
      if (n) answerPending(p, out, n, true);
      break;
    }
    logQuery(p.qname, p.client, false);
    if (!p.hasEcs)
      cachePut(cacheKey(p.qname, p.qtype, p.qclass, p.qflags, p.dnssecOk),
               cacheKey2(p.qname), buf, len);
    answerPending(p, buf, len, false);
    break;
  }
  }
  return handled;
}
static void pollPendingTimeouts() {
  uint32_t now = millis();
  for (auto& p : pending) {
    if (!p.active) continue;
    uint32_t age = now - p.sentMs;
    if (p.tries == 1 && age >= UPSTREAM_RETRY_MS) {
      p.tries = 2;
      upstreamBadUntilMs = now + 5UL * 60000UL;  // skip dead primary 5 min
      forwardUdp(p, cfg.upstream2);
    } else if (age >= UPSTREAM_DEADLINE_MS) {
      p.active = false;
      stats.servfail++;
      uint8_t out[600];
      size_t n = buildResponse(p.query, p.qlen, out, sizeof(out), 2, nullptr, 0, 0, 0);
      if (n) answerPending(p, out, n, true);
    }
  }
}
static int pollDnsUdp() {
  // Drain several packets per call: one-packet-per-loop plus delay(1)
  // quantized every query by ~0.5 ms and capped throughput.
  int handled = 0;
  for (int iter = 0; iter < 8; iter++) {
    int len = dnsUdp.parsePacket();
    if (len <= 0) break;
    handled++;
    if (len < 12) { dnsUdp.clear(); stats.dropped++; continue; }
    IPAddress client = dnsUdp.remoteIP();
    uint16_t port = dnsUdp.remotePort();
    static uint8_t q[MAX_PACKET], out[MAX_PACKET];
    if (len > (int)sizeof(q)) { dnsUdp.clear(); stats.dropped++; continue; }
    len = dnsUdp.read(q, len);
    if (len < 12) continue;
    if (!isLanIp(client) || !rateOk(client)) { stats.dropped++; continue; }
    int n = handleQuery(q, len, client, port, out, sizeof(out), false);
    if (n > 0) sendUdp(client, port, out, n);
  }
  return handled;
}
// Non-blocking DNS-over-TCP: one connection at a time, driven by loop().
// A client that connects and sends nothing (slowloris) no longer holds
// the single-threaded loop — UDP keeps being served while it trickles,
// and a total deadline cuts it off.
static WiFiClient tcpClient;
static uint8_t tcpBuf[MAX_PACKET];
static size_t tcpWant = 0, tcpGot = 0;
static uint32_t tcpDeadlineMs = 0;
static int tcpQueries = 0;
static void pollDnsTcp() {
  if (!tcpClient || !tcpClient.connected()) {
    if (tcpClient) tcpClient.stop();
    tcpClient = dnsTcp.accept();
    if (!tcpClient) return;
    IPAddress client = tcpClient.remoteIP();
    if (!isLanIp(client) || !rateOk(client, TCP_RATE_QPS, true)) {
      tcpClient.stop();
      tcpClient = WiFiClient();
      return;
    }
    tcpClient.setNoDelay(true);
    tcpWant = tcpGot = 0;
    tcpQueries = 0;
    tcpDeadlineMs = millis() + 2000;  // total, not per-byte
  }
  if ((int32_t)(millis() - tcpDeadlineMs) >= 0) {
    tcpClient.stop();
    tcpClient = WiFiClient();
    return;
  }
  int avail = tcpClient.available();
  if (avail <= 0) return;
  if (tcpWant == 0) {
    // 2-byte length prefix, possibly split across packets.
    static uint8_t lenBuf[2];
    static size_t lenGot = 0;
    while (lenGot < 2 && tcpClient.available() > 0) {
      int c = tcpClient.read();
      if (c < 0) break;
      lenBuf[lenGot++] = (uint8_t)c;
    }
    if (lenGot < 2) return;
    tcpWant = (lenBuf[0] << 8) | lenBuf[1];
    lenGot = 0;
    tcpGot = 0;
    if (tcpWant < 12 || tcpWant > sizeof(tcpBuf)) {
      tcpClient.stop();
      tcpClient = WiFiClient();
      return;
    }
    avail = tcpClient.available();
    if (avail <= 0) return;
  }
  int r = tcpClient.read(tcpBuf + tcpGot,
                         min(avail, (int)(tcpWant - tcpGot)));
  if (r > 0) tcpGot += r;
  if (tcpGot < tcpWant) return;
  static uint8_t* out = nullptr;  // heap: 4 KB in BSS overflowed classic DRAM
  if (!out) out = (uint8_t*)malloc(4096);
  if (out) {
    int n = handleQuery(tcpBuf, tcpWant, tcpClient.remoteIP(),
                        tcpClient.remotePort(), out, 4096, true);
    if (n > 0) {
      uint8_t lb[2] = {(uint8_t)(n >> 8), (uint8_t)n};
      tcpClient.write(lb, 2);
      tcpClient.write(out, n);
    }
  }
  tcpWant = tcpGot = 0;
  if (++tcpQueries >= 4) {
    tcpClient.stop();
    tcpClient = WiFiClient();
  } else {
    tcpDeadlineMs = millis() + 1000;  // next pipelined query budget
  }
}

// ---------------------------------------------------------------- web UI ---
#include "webui.h"
// The WebServer only listens on loopback; a small proxy on :80 in
// front of it enforces Content-Length caps and total deadlines BEFORE
// the framework reads a body into RAM (pre-auth slowloris / giant body
// used to freeze DNS and trip the watchdog). Small requests are fully
// buffered by the proxy, so the framework parse never waits on the LAN.
static WebServer server(IPAddress(127, 0, 0, 1), 8081);
static WiFiServer httpProxy(80);
static DNSServer captiveDns;
static String sessionToken;
static uint32_t sessionExpiryMs = 0;
static File listUploadFile;
static bool listUploadOk = false;
static bool listUploadTooBig = false;
static bool listUploadStarted = false;
static size_t listUploadBytes = 0;
static uint32_t lastListUpdateMs = 0;

static String hexOf(const uint8_t* data, size_t len) {
  String out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; i++) { char b[3]; snprintf(b, 3, "%02x", data[i]); out += b; }
  return out;
}
static String sha256Hex(const String& s) {
  uint8_t digest[32];
  dnsutil::sha256((const uint8_t*)s.c_str(), s.length(), digest);
  return hexOf(digest, 32);
}
static String randomHex(size_t bytes) {
  String out;
  while (bytes) {
    uint32_t r = esp_random();
    size_t take = bytes < 4 ? bytes : 4;
    out += hexOf((const uint8_t*)&r, take);
    bytes -= take;
  }
  return out;
}
static bool configured() { return cfg.adminHash.length() > 0; }
// Password storage v2: "v2$<iterations>$<saltHex>$<hashHex>", iterated
// SHA-256 with a 128-bit random salt. Legacy single-round hashes are
// verified once and upgraded on successful login/setup.
static const int kHashIterations = 10000;
static String hashPassword(const String& pw) {
  String salt = randomHex(16);
  uint8_t h[32];
  String seed = salt + ":" + pw;
  dnsutil::sha256((const uint8_t*)seed.c_str(), seed.length(), h);
  for (int i = 1; i < kHashIterations; i++) {
    uint8_t buf[32 + 32];
    memcpy(buf, h, 32);
    memcpy(buf + 32, salt.c_str(), 32);
    dnsutil::sha256(buf, sizeof(buf), h);
    if (dnsRunning && (i & 0x1FF) == 0) {  // keep DNS alive while hashing
      pollDnsUdp(); pollUpstream(); pollPendingTimeouts();
    }
  }
  return "v2$" + String(kHashIterations) + "$" + salt + "$" + hexOf(h, 32);
}
static bool constTimeEq(const String& a, const String& b) {
  if (a.length() != b.length()) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < a.length(); i++) diff |= a[i] ^ b[i];
  return diff == 0;
}
static bool checkPassword(const String& pw) {
  if (!cfg.adminHash.length()) return false;  // virgin: no password exists
  if (cfg.adminHash.startsWith("v2$")) {
    int p1 = cfg.adminHash.indexOf('$', 3);
    int p2 = p1 < 0 ? -1 : cfg.adminHash.indexOf('$', p1 + 1);
    if (p1 < 0 || p2 < 0) return false;
    int iterations = cfg.adminHash.substring(3, p1).toInt();
    String salt = cfg.adminHash.substring(p1 + 1, p2);
    String expect = cfg.adminHash.substring(p2 + 1);
    if (iterations < 1 || iterations > 200000 || salt.length() != 32) return false;
    uint8_t h[32];
    String seed = salt + ":" + pw;
    dnsutil::sha256((const uint8_t*)seed.c_str(), seed.length(), h);
    for (int i = 1; i < iterations; i++) {
      uint8_t buf[64];
      memcpy(buf, h, 32);
      memcpy(buf + 32, salt.c_str(), 32);
      dnsutil::sha256(buf, sizeof(buf), h);
      if (dnsRunning && (i & 0x1FF) == 0) {
        pollDnsUdp(); pollUpstream(); pollPendingTimeouts();
      }
    }
    return constTimeEq(hexOf(h, 32), expect);
  }
  // Legacy: hex sha256(salt:password), salt in its own NVS key.
  String legacySalt;
  if (prefs.begin("xoads", true)) {
    legacySalt = prefs.getString("salt", "");
    prefs.end();
  }
  if (!legacySalt.length()) return false;
  if (!constTimeEq(sha256Hex(legacySalt + ":" + pw), cfg.adminHash)) return false;
  cfg.adminHash = hashPassword(pw);  // upgrade in place
  if (saveConfig()) eraseLegacyKeys();
  return true;
}
static IPAddress clientIp() {
  IPAddress ip;
  String h = server.header("X-XoAds-Client-IP");
  if (h.length() && ip.fromString(h)) return ip;
  return server.client().remoteIP();
}
static bool authed() {
  // Nobody is authenticated by default — not on a virgin board, not on
  // the setup/recovery AP (its password is public). A virgin board can
  // only use the setup form until the admin password exists.
  if (!sessionToken.length()) return false;
  if ((int32_t)(millis() - sessionExpiryMs) >= 0) {
    sessionToken = "";
    return false;
  }
  String cookie = server.header("Cookie");
  int i = cookie.indexOf("session=");
  if (i < 0) return false;
  String value = cookie.substring(i + 8);
  int semi = value.indexOf(';');
  if (semi >= 0) value = value.substring(0, semi);
  value.trim();
  return constTimeEq(value, sessionToken);
}
static void sendJson(const String& body) {
  server.sendHeader("Cache-Control", "no-store");
  server.sendHeader("X-Content-Type-Options", "nosniff");
  server.send(200, "application/json", body);
}
static String jsonEsc(const String& s) {
  String out;
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '"' || c == '\\') { out += '\\'; out += c; }
    else if (c == '\n') out += "\\n";
    else if ((uint8_t)c >= 0x20) out += c;
  }
  return out;
}
static void sendCode(bool ok, const char* code, const String& message) {
  sendJson(String("{\"ok\":") + (ok ? "true" : "false") + ",\"code\":\"" + code +
           "\",\"message\":\"" + jsonEsc(message) + "\"}");
}
static bool requireAuth() {
  if (authed()) return true;
  server.send(401, "application/json",
              "{\"ok\":false,\"code\":\"unauthorized\",\"error\":\"unauthorized\"}");
  return false;
}
static bool requireCsrf() {  // custom header => cross-site forms can't forge it
  if (server.header("X-Requested-With") == "fetch") return true;
  server.send(403, "application/json",
              "{\"ok\":false,\"code\":\"csrf\",\"error\":\"csrf\"}");
  return false;
}
// Per-client login throttling: one LAN device must not lock the owner
// out, and a successful login clears that client's counter.
struct LoginSlot { uint32_t ip = 0, windowMs = 0; uint8_t fails = 0; };
static LoginSlot loginSlots[16];
static LoginSlot* loginSlot(IPAddress ip, bool create) {
  uint32_t key = (uint32_t)ip, now = millis();
  LoginSlot* oldest = &loginSlots[0];
  for (auto& s : loginSlots) {
    if (s.ip == key) {
      if (now - s.windowMs > 60000) { s.windowMs = now; s.fails = 0; }
      return &s;
    }
    if (s.windowMs < oldest->windowMs) oldest = &s;
  }
  if (!create) return nullptr;
  oldest->ip = key; oldest->windowMs = now; oldest->fails = 0;
  return oldest;
}
static uint32_t loginGlobalWindowMs = 0;
static uint8_t loginGlobalFails = 0;
static bool loginRateOk(IPAddress ip) {
  // Per-IP cap plus a global cap: rotating source IPs cannot turn the
  // login into an unbounded hash oracle. The global cap is generous
  // enough that the owner is not locked out by normal typos.
  uint32_t now = millis();
  if (now - loginGlobalWindowMs > 60000) {
    loginGlobalWindowMs = now;
    loginGlobalFails = 0;
  }
  LoginSlot* s = loginSlot(ip, true);
  return s && s->fails < 5 && loginGlobalFails < 30;
}
static void loginFailed(IPAddress ip) {
  LoginSlot* s = loginSlot(ip, true);
  if (s) s->fails++;
  if (loginGlobalFails < 255) loginGlobalFails++;
}

// ---------------------------------------------------------- HTTP proxy ---
// State machine driven by loop(): accept -> read headers (cap+deadline)
// -> validate Content-Length per route -> buffer small body whole (or
// stream an authenticated upload) -> forward to loopback WebServer ->
// relay response. DNS polling continues between steps.
struct HttpProxy {
  WiFiClient client, upstream;
  uint8_t state = 0;  // 0 idle 1 head 2 small-body 3 upload 4 response
  String head, body;
  size_t bodyWant = 0, bodyGot = 0;
  uint32_t deadlineMs = 0, lastActivityMs = 0;
  bool upload = false;
};
static HttpProxy proxy;
static void proxyClose() {
  if (proxy.client) proxy.client.stop();
  if (proxy.upstream) proxy.upstream.stop();
  proxy.client = WiFiClient();
  proxy.upstream = WiFiClient();
  proxy.state = 0;
  proxy.head = ""; proxy.body = "";
}
static void proxyReject(int code, const char* text) {
  if (proxy.client) {
    const char* body = "{\"ok\":false,\"code\":\"too_large\"}";
    proxy.client.printf("HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n"
                        "Content-Length: %u\r\nConnection: close\r\n\r\n%s",
                        code, text, (unsigned)strlen(body), body);
    proxy.client.flush();
  }
  proxyClose();
}
static String proxyHeader(const String& head, const char* name) {
  String lower = head;
  lower.toLowerCase();
  String key = String("\r\n") + name + ":";
  key.toLowerCase();
  int i = lower.indexOf(key);
  if (i < 0) return "";
  int v = i + key.length();
  int e = head.indexOf("\r\n", v);
  String val = head.substring(v, e < 0 ? head.length() : e);
  val.trim();
  return val;
}
static bool proxySessionOk(const String& head) {
  if (!sessionToken.length()) return false;
  if ((int32_t)(millis() - sessionExpiryMs) >= 0) return false;
  String cookie = proxyHeader(head, "Cookie");
  int i = cookie.indexOf("session=");
  if (i < 0) return false;
  String v = cookie.substring(i + 8);
  int semi = v.indexOf(';');
  if (semi >= 0) v = v.substring(0, semi);
  v.trim();
  return constTimeEq(v, sessionToken);
}
static bool proxyConnectUpstream() {
  proxy.upstream = WiFiClient();
  if (!proxy.upstream.connect(IPAddress(127, 0, 0, 1), 8081)) return false;
  proxy.upstream.setNoDelay(true);
  // Rebuild head: drop any spoofed client-IP header, inject the real
  // one, force Connection: close so the relay knows when it ends.
  String out;
  int pos = 0;
  while (pos < (int)proxy.head.length()) {
    int e = proxy.head.indexOf("\r\n", pos);
    if (e < 0) e = proxy.head.length();
    String line = proxy.head.substring(pos, e);
    String ll = line; ll.toLowerCase();
    if (!ll.startsWith("x-xoads-client-ip:") &&
        !ll.startsWith("connection:") && line.length())
      out += line + "\r\n";
    pos = e + 2;
    if (e >= (int)proxy.head.length()) break;
  }
  out += "X-XoAds-Client-IP: " + proxy.client.remoteIP().toString() + "\r\n";
  out += "Connection: close\r\n\r\n";
  proxy.upstream.write((const uint8_t*)out.c_str(), out.length());
  return true;
}
// Strict head validation: the proxy and the framework must agree on
// framing. Duplicate Content-Length/Transfer-Encoding/Content-Type/
// Cookie/Host, bare CR or LF (header injection), non-digit lengths and
// multipart outside upload routes previously let a pre-auth client
// stall the loop for ~5 s per request.
static bool proxyHeadValid(const String& head, bool uploadRoute) {
  for (size_t i = 0; i < head.length(); i++) {
    if (head[i] == '\r' && (i + 1 >= head.length() || head[i + 1] != '\n'))
      return false;
    if (head[i] == '\n' && (i == 0 || head[i - 1] != '\r')) return false;
    if ((uint8_t)head[i] < 0x09) return false;
  }
  static const char* kSingle[] = {"content-length", "transfer-encoding",
                                  "content-type", "cookie", "host",
                                  "x-requested-with"};
  String lower = head;
  lower.toLowerCase();
  for (const char* name : kSingle) {
    String key = String("\r\n") + name + ":";
    int first = lower.indexOf(key);
    if (first >= 0 && lower.indexOf(key, first + 1) >= 0) return false;
  }
  String ct = proxyHeader(head, "Content-Type");
  ct.toLowerCase();
  bool multipart = ct.startsWith("multipart/");
  if (multipart != uploadRoute && ct.length()) {
    // Uploads must be multipart; nothing else may be (framework would
    // wait for a boundary ignoring Content-Length).
    if (multipart || uploadRoute) return false;
  }
  return true;
}
static void pollHttpProxy() {
  uint32_t now = millis();
  if (proxy.state == 0) {
    proxy.client = httpProxy.accept();
    if (!proxy.client) return;
    if (!isLanIp(proxy.client.remoteIP())) {  // panel is LAN/AP only
      proxy.client.stop();
      proxy.client = WiFiClient();
      return;
    }
    proxy.client.setNoDelay(true);
    proxy.state = 1;
    proxy.head = "";
    proxy.head.reserve(1024);
    proxy.deadlineMs = now + 5000;
    return;
  }
  if ((int32_t)(now - proxy.deadlineMs) >= 0) { proxyClose(); return; }
  if (proxy.state == 1) {
    int avail = proxy.client.available();
    if (avail <= 0) {
      if (!proxy.client.connected()) proxyClose();
      return;
    }
    char buf[512];
    int r = proxy.client.read((uint8_t*)buf, min(avail, (int)sizeof(buf)));
    if (r <= 0) return;
    // Split head/body if both arrived together.
    size_t before = proxy.head.length();
    for (int i = 0; i < r; i++) proxy.head += buf[i];
    int split = proxy.head.indexOf("\r\n\r\n");
    if (split < 0) {
      if (proxy.head.length() > 4096) proxyReject(431, "Headers Too Large");
      return;
    }
    proxy.body = proxy.head.substring(split + 4);
    proxy.head = proxy.head.substring(0, split + 2);
    (void)before;
    String firstLine = proxy.head.substring(0, proxy.head.indexOf("\r\n"));
    bool isPost = firstLine.startsWith("POST ");
    if (!isPost && !firstLine.startsWith("GET ")) {
      proxyReject(405, "Method Not Allowed");
      return;
    }
    String path = "";
    int sp1 = firstLine.indexOf(' '), sp2 = firstLine.indexOf(' ', sp1 + 1);
    if (sp1 > 0 && sp2 > sp1) path = firstLine.substring(sp1 + 1, sp2);
    int qm = path.indexOf('?');
    if (qm >= 0) path = path.substring(0, qm);
    if (proxyHeader(proxy.head, "Transfer-Encoding").length()) {
      proxyReject(411, "Length Required");
      return;
    }
    String cl = proxyHeader(proxy.head, "Content-Length");
    long contentLength = 0;
    for (size_t i = 0; i < cl.length(); i++) {
      if (cl[i] < '0' || cl[i] > '9') { proxyReject(400, "Bad Request"); return; }
      contentLength = contentLength * 10 + (cl[i] - '0');
      if (contentLength > 2000000) break;
    }
    if (isPost && path == "/setup") {
      // Only write without a custom CSRF header (plain form): when
      // Origin/Referer is present it must be an http:// URL whose host
      // is EXACTLY this device (audit A1: substring matching let
      // xoads.local.attacker.example through). Both absent is still
      // accepted: some captive-portal mini-browsers strip them, and a
      // cross-site browser POST always carries Origin in modern
      // browsers, so rejecting absence would risk breaking first-run
      // setup for no real CSRF gain. A LAN attacker can forge headers
      // anyway; this check is about drive-by websites.
      String origin = proxyHeader(proxy.head, "Origin");
      if (!origin.length()) origin = proxyHeader(proxy.head, "Referer");
      if (origin.length() &&
          !xoads::originHostAllowed(origin.c_str(),
                                    WiFi.localIP().toString().c_str())) {
        proxyReject(403, "Forbidden");
        return;
      }
    }
    proxy.upload = isPost && (path == "/api/ota" || path == "/api/upload-list");
    if (!proxyHeadValid(proxy.head, proxy.upload)) {
      proxyReject(400, "Bad Request");
      return;
    }
    size_t cap = proxy.upload ? (size_t)(1600000) : (size_t)MAX_HTTP_BODY;
    if ((size_t)contentLength > cap) { proxyReject(413, "Payload Too Large"); return; }
    if (proxy.upload) {
      // Uploads stream (too big to buffer): require auth + CSRF up
      // front so a pre-auth trickle never reaches the framework.
      if (!proxySessionOk(proxy.head) ||
          proxyHeader(proxy.head, "X-Requested-With") != "fetch") {
        proxyReject(401, "Unauthorized");
        return;
      }
      if (!proxyConnectUpstream()) { proxyClose(); return; }
      // Audit A2: head+body may arrive in one TCP segment with bytes
      // beyond Content-Length (pipelined garbage / smuggled request).
      // Forward at most the declared length; the excess is discarded
      // with the connection, never written upstream.
      size_t fwd = xoads::bodyBytesToForward(0, (size_t)contentLength,
                                             proxy.body.length());
      if (fwd)
        proxy.upstream.write((const uint8_t*)proxy.body.c_str(), fwd);
      proxy.bodyGot = fwd;
      proxy.bodyWant = contentLength;
      proxy.body = "";
      proxy.state = proxy.bodyGot >= proxy.bodyWant ? 4 : 3;
      proxy.deadlineMs = now + 120000;
      proxy.lastActivityMs = now;
      return;
    }
    proxy.bodyWant = contentLength;
    proxy.bodyGot = xoads::bodyBytesToForward(0, proxy.bodyWant,
                                              proxy.body.length());
    if (proxy.body.length() > proxy.bodyGot)
      proxy.body = proxy.body.substring(0, proxy.bodyGot);
    proxy.state = 2;
    proxy.deadlineMs = now + 10000;
    if (proxy.bodyGot >= proxy.bodyWant) {
      if (!proxyConnectUpstream()) { proxyClose(); return; }
      if (proxy.body.length())
        proxy.upstream.write((const uint8_t*)proxy.body.c_str(),
                             proxy.body.length());
      proxy.state = 4;
      proxy.deadlineMs = now + 30000;
      proxy.lastActivityMs = now;
    }
    return;
  }
  if (proxy.state == 2) {
    int avail = proxy.client.available();
    if (avail > 0) {
      char buf[1024];
      size_t want = min((size_t)avail,
                        min(sizeof(buf), proxy.bodyWant - proxy.bodyGot));
      int r = proxy.client.read((uint8_t*)buf, want);
      for (int i = 0; i < r; i++) proxy.body += buf[i];
      if (r > 0) proxy.bodyGot += r;
    } else if (!proxy.client.connected()) {
      proxyClose();
      return;
    }
    if (proxy.bodyGot >= proxy.bodyWant) {
      if (!proxyConnectUpstream()) { proxyClose(); return; }
      if (proxy.body.length())
        proxy.upstream.write((const uint8_t*)proxy.body.c_str(),
                             proxy.body.length());
      proxy.body = "";
      proxy.state = 4;
      proxy.deadlineMs = now + 30000;
      proxy.lastActivityMs = now;
    }
    return;
  }
  if (proxy.state == 3) {  // authenticated upload streaming
    int avail = proxy.client.available();
    if (avail > 0) {
      uint8_t buf[1024];
      size_t want = min((size_t)avail,
                        min(sizeof(buf), proxy.bodyWant - proxy.bodyGot));
      int r = proxy.client.read(buf, want);
      if (r > 0) {
        proxy.upstream.write(buf, r);
        proxy.bodyGot += r;
        proxy.lastActivityMs = now;
      }
    } else if (!proxy.client.connected()) {
      proxyClose();
      return;
    }
    if (now - proxy.lastActivityMs > 15000) { proxyClose(); return; }
    if (proxy.bodyGot >= proxy.bodyWant) {
      proxy.state = 4;
      proxy.deadlineMs = now + 30000;
      proxy.lastActivityMs = now;
    }
    return;
  }
  if (proxy.state == 4) {  // relay response
    int avail = proxy.upstream.available();
    if (avail > 0) {
      uint8_t buf[1024];
      int room = proxy.client.availableForWrite();
      if (room <= 0) {
        if (now - proxy.lastActivityMs > 5000) proxyClose();  // slow-read
        return;
      }
      int r = proxy.upstream.read(buf, min(min(avail, room), (int)sizeof(buf)));
      if (r > 0) {
        proxy.client.write(buf, r);
        proxy.lastActivityMs = now;
      }
      return;
    }
    if (!proxy.upstream.connected() || now - proxy.lastActivityMs > 5000) {
      proxy.client.flush();
      proxyClose();
    }
  }
}
// Strict flat-JSON body parsing with an allowlist of keys/kinds.
static xoads::JsonField* jsonFields = nullptr;  // heap, allocated on first use
static int parseBody(const char* const* allowed, int allowedCount) {
  if (!jsonFields)
    jsonFields = (xoads::JsonField*)calloc(24, sizeof(xoads::JsonField));
  if (!jsonFields) return -1;
  String lenHdr = server.header("Content-Length");
  if (lenHdr.length() && lenHdr.toInt() > MAX_HTTP_BODY) return -2;
  String body = server.arg("plain");
  if (body.length() > MAX_HTTP_BODY) return -2;
  int n = xoads::parseFlatJson(body.c_str(), jsonFields, 24);
  if (n < 0) return -1;
  for (int i = 0; i < n; i++) {
    bool known = false;
    for (int j = 0; j < allowedCount; j++)
      if (strcmp(jsonFields[i].key, allowed[j]) == 0) { known = true; break; }
    if (!known) return -1;
  }
  return n;
}
static const xoads::JsonField* fieldOf(int n, const char* key, uint8_t kind) {
  const xoads::JsonField* f = xoads::jsonFind(jsonFields, n, key);
  return (f && f->kind == kind) ? f : nullptr;
}
static bool bodyStr(int n, const char* key, String& out) {
  const xoads::JsonField* f = fieldOf(n, key, 0);
  if (!f) return false;
  out = f->value;
  return true;
}
static bool bodyBool(int n, const char* key, bool& out) {
  const xoads::JsonField* f = fieldOf(n, key, 2);
  if (!f) return false;
  out = f->boolean;
  return true;
}
static bool bodyNum(int n, const char* key, long& out) {
  const xoads::JsonField* f = fieldOf(n, key, 1);
  if (!f) return false;
  out = f->num;
  return true;
}
static bool hasField(int n, const char* key) {
  return xoads::jsonFind(jsonFields, n, key) != nullptr;
}
static String htmlEsc(const String& s) {
  String out;
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '&') out += "&amp;";
    else if (c == '<') out += "&lt;";
    else if (c == '>') out += "&gt;";
    else if (c == '"') out += "&quot;";
    else if (c == '\'') out += "&#39;";
    else out += c;
  }
  return out;
}

// ------------------------------------------------------- blocklist fetch ---
// HTTPS only, pinned CAs, redirects followed manually with each target
// re-validated (an https URL must not bounce to http or a LAN address).
// DNS keeps being served while the download runs.
static bool downloadBlocklist(String& message, const char** codeOut = nullptr) {
  auto fail = [&](const char* code, const String& msg) {
    message = msg;
    if (codeOut) *codeOut = code;
    return false;
  };
  if (!cfg.blocklistUrl.length())
    return fail("list_invalid", "URL da blocklist não configurada / Blocklist URL not set.");
  if (!xoads::validHttpsUrl(cfg.blocklistUrl.c_str()))
    return fail("list_invalid",
                "URL recusada: precisa ser HTTPS público com CA conhecida "
                "(http e certificado próprio não são aceitos; use o upload pelo painel) / "
                "URL refused: public HTTPS with a known CA required.");
  String url = cfg.blocklistUrl;
  for (int hop = 0; hop <= 3; hop++) {
    WiFiClientSecure secure;
    applyRootCAs(secure);
    secure.setTimeout(5);
    HTTPClient http;
    if (!http.begin(secure, url)) return fail("list_invalid", "URL inválida / Invalid URL.");
    http.setTimeout(5000);  // handshake stall is bounded; body polls DNS
    http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
    const char* hdrs[] = {"Location"};
    http.collectHeaders(hdrs, 1);
    int code = http.GET();
    if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
      String loc = http.header("Location");
      http.end();
      if (!xoads::validHttpsUrl(loc.c_str()))
        return fail("list_invalid", "Redirect recusado / Redirect refused.");
      url = loc;
      continue;
    }
    if (code != 200) { http.end(); return fail("list_invalid", "HTTP " + String(code)); }
    int total = http.getSize();  // -1 = chunked/unknown
    if (total == 0 || total > (int)(16 + BLOCKLIST_MAX_DOMAINS * 8)) {
      http.end();
      return fail("too_large", "Tamanho inesperado / Unexpected size.");
    }
    LittleFS.remove(gBlocklist.inactivePath());
    File f = LittleFS.open(gBlocklist.inactivePath(), "w");
    if (!f) { http.end(); return fail("list_invalid", "Sem espaço na flash / No flash space."); }
    WiFiClient* stream = http.getStreamPtr();
    uint8_t buf[1024];
    size_t written = 0;
    uint32_t deadline = millis() + 60000;
    bool writeOk = true;
    while ((total < 0 || written < (size_t)total) &&
           (int32_t)(millis() - deadline) < 0) {
      esp_task_wdt_reset();
      pollDnsUdp(); pollUpstream(); pollPendingTimeouts(); pollDnsTcp();
      int avail = stream->available();
      if (!avail) {
        if (total < 0 && !stream->connected()) break;
        delay(2);
        continue;
      }
      size_t want = min((size_t)avail, sizeof(buf));
      if (total > 0) want = min(want, (size_t)total - written);
      int n = stream->readBytes(buf, want);
      if (n <= 0) break;
      if (f.write(buf, n) != (size_t)n) { writeOk = false; break; }
      written += n;
      if (written > 16 + (size_t)BLOCKLIST_MAX_DOMAINS * 8) { writeOk = false; break; }
    }
    f.close();
    http.end();
    if (!writeOk || written <= 16 || (total > 0 && written != (size_t)total)) {
      LittleFS.remove(gBlocklist.inactivePath());
      return fail("list_invalid", "Download incompleto / Incomplete download.");
    }
    if (!gBlocklist.activateFile(gBlocklist.inactivePath()))
      return fail("list_invalid",
                  "Arquivo inválido (CRC/formato/limite de domínios); lista anterior mantida / "
                  "Invalid file; previous list kept.");
    cacheClear();
    message = "Blocklist atualizada: " + String(gBlocklist.count()) + " domínios.";
    if (codeOut) *codeOut = "list_updated";
    return true;
  }
  return fail("list_invalid", "Redirects demais / Too many redirects.");
}

static void factoryReset() {
  sessionToken = "";
  if (prefs.begin("xoads", false)) {
    prefs.clear();
    prefs.end();
  }
  WiFi.disconnect(true, true);  // erase stored STA credentials
  esp_wifi_restore();           // and the system Wi-Fi NVS config
  LittleFS.remove("/block_a.bin");
  LittleFS.remove("/block_b.bin");
  LittleFS.remove("/block_tmp.bin");
  delay(300);
  ESP.restart();
}

static long upstreamLatencyMs = -1;
static String updateVersion, updateUrl;
static uint32_t lastUpdateCheckMs = 0, lastUpdateAttemptMs = 0;
static void checkForUpdate() {
  // At most every 6 h after a successful check (10 min retry after a
  // failure, so a status call before NTP sync does not suppress the
  // banner for 6 h). Sees pre-releases: /releases/latest would hide
  // them, and this project ships pre-releases. Never auto-installs.
  uint32_t now = millis();
  if (lastUpdateCheckMs && now - lastUpdateCheckMs < 6UL * 3600000UL) return;
  if (lastUpdateAttemptMs && now - lastUpdateAttemptMs < 600000UL) return;
  lastUpdateAttemptMs = now;
  WiFiClientSecure client;
  applyRootCAs(client);
  client.setTimeout(3);
  HTTPClient http;
  if (!http.begin(client,
                  "https://api.github.com/repos/ItsNotNILO/XoAds/releases?per_page=5"))
    return;
  http.addHeader("User-Agent", "XoAds/" FW_VERSION);
  http.setTimeout(3000);
  http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
  if (http.GET() != 200) { http.end(); return; }
  String body;
  body.reserve(8192);
  WiFiClient* stream = http.getStreamPtr();
  uint32_t deadline = millis() + 4000;
  while (body.length() < 65536 && stream->connected() &&
         (int32_t)(millis() - deadline) < 0) {
    pollDnsUdp(); pollUpstream(); pollPendingTimeouts(); pollDnsTcp();
    int avail = stream->available();
    if (!avail) { delay(2); continue; }
    char buf[1024];
    int r = stream->read((uint8_t*)buf, min(avail, (int)sizeof(buf)));
    if (r <= 0) break;
    for (int i = 0; i < r; i++) body += buf[i];
  }
  http.end();
  lastUpdateCheckMs = now;
  String bestTag, bestUrl;
  int pos = 0;
  String lastHtmlUrl;  // html_url precedes tag_name in each release object
  while (true) {
    int t = body.indexOf("\"tag_name\"", pos);
    int h = body.indexOf("\"html_url\"", pos);
    if (h >= 0 && (t < 0 || h < t)) {
      int u1 = body.indexOf('"', body.indexOf(':', h) + 1);
      int u2 = u1 < 0 ? -1 : body.indexOf('"', u1 + 1);
      if (u1 >= 0 && u2 > u1) lastHtmlUrl = body.substring(u1 + 1, u2);
      pos = h + 10;
      continue;
    }
    if (t < 0) break;
    int q1 = body.indexOf('"', body.indexOf(':', t) + 1);
    int q2 = q1 < 0 ? -1 : body.indexOf('"', q1 + 1);
    if (q1 < 0 || q2 < 0) break;
    String tag = body.substring(q1 + 1, q2);
    String url = lastHtmlUrl;
    if (xoads::compareVersion(tag.c_str(), FW_VERSION) > 0 &&
        (!bestTag.length() ||
         xoads::compareVersion(tag.c_str(), bestTag.c_str()) > 0) &&
        url.startsWith("https://github.com/")) {
      bestTag = tag;
      bestUrl = url;
    }
    pos = q2 + 1;
  }
  updateVersion = bestTag.startsWith("v") ? bestTag.substring(1) : bestTag;
  updateUrl = bestUrl;
}
static long measureUpstreamLatency() {
  IPAddress up;
  if (!up.fromString(cfg.upstream1)) return -1;
  uint8_t q[64];
  put16(q, (uint16_t)esp_random()); put16(q + 2, 0x0100);
  put16(q + 4, 1); put16(q + 6, 0); put16(q + 8, 0); put16(q + 10, 0);
  size_t n = encodeName("example.com", q + 12, sizeof(q) - 12);
  if (!n) return -1;
  put16(q + 12 + n, 1); put16(q + 12 + n + 2, 1);
  WiFiUDP udp;
  udp.begin(0);
  uint32_t t0 = millis();
  udp.beginPacket(up, 53);
  udp.write(q, 12 + n + 4);
  udp.endPacket();
  long result = -1;
  while (millis() - t0 < 800) {
    pollDnsUdp(); pollUpstream(); pollPendingTimeouts(); pollDnsTcp();
    if (udp.parsePacket() >= 12) { result = (long)(millis() - t0); break; }
    delay(2);
  }
  udp.stop();
  upstreamLatencyMs = result;
  return result;
}
static String backupJson() {
  String j = "{\"app\":\"xoads\",\"version\":\"" FW_VERSION "\"";
  j += ",\"up1\":\"" + jsonEsc(cfg.upstream1) + "\",\"up2\":\"" + jsonEsc(cfg.upstream2) + "\"";
  j += ",\"doh\":" + String(cfg.useDoH ? "true" : "false");
  j += ",\"dohstrict\":" + String(cfg.dohStrict ? "true" : "false");
  j += ",\"dohurl\":\"" + jsonEsc(cfg.dohUrl) + "\"";
  j += ",\"bmode\":" + String(cfg.blockMode);
  j += ",\"safes\":" + String(cfg.safeSearch ? "true" : "false");
  j += ",\"rebind\":" + String(cfg.rebind ? "true" : "false");
  j += ",\"qlog\":" + String(cfg.queryLog ? "true" : "false");
  j += ",\"cats\":" + String(cfg.cats);
  j += ",\"allow\":\"" + jsonEsc(cfg.allowList) + "\"";
  j += ",\"block\":\"" + jsonEsc(cfg.blockList) + "\"";
  j += ",\"local\":\"" + jsonEsc(cfg.localRecords) + "\"";
  j += ",\"blurl\":\"" + jsonEsc(cfg.blocklistUrl) + "\"";
  j += ",\"staticIp\":\"" + jsonEsc(cfg.staticIp) + "\"";
  j += ",\"gateway\":\"" + jsonEsc(cfg.gateway) + "\"";
  j += ",\"netmask\":\"" + jsonEsc(cfg.netmask) + "\"}";
  return j;
}
static bool validLocalRecords(const String& s) {
  if (s.length() > 511) return false;
  if (!s.length()) return true;
  int start = 0;
  while (start < (int)s.length()) {
    int semi = s.indexOf(';', start);
    if (semi < 0) semi = s.length();
    String item = s.substring(start, semi);
    item.trim();
    if (item.length()) {
      int eq = item.indexOf('=');
      if (eq <= 0) return false;
      String name = item.substring(0, eq);
      name.trim(); name.toLowerCase();
      String addr = item.substring(eq + 1);
      addr.trim();
      uint8_t ip[4];
      // Local records point at LAN addresses only; a public IP here
      // would become a rebinding/cloaking bypass.
      if (!xoads::parseIPv4(addr.c_str(), ip) || !xoads::isPrivateIPv4(ip) ||
          ip[0] == 0 || ip[0] >= 224)
        return false;
      String bare = name.startsWith("*.") ? name.substring(2) : name;
      char norm[256];
      bool okName = dnsutil::normalizeDomain(bare.c_str(), norm, sizeof(norm)) ||
                    (bare.length() >= 2 && bare.indexOf('.') < 0 &&
                     bare.indexOf(' ') < 0);
      if (!okName) return false;
      // Public name -> LAN address is a rebinding bypass if a shared
      // backup smuggles it in: local records are for internal names.
      if (bare.indexOf('.') >= 0 && !isInternalName(bare.c_str()))
        return false;
    }
    start = semi + 1;
  }
  return true;
}

static String scanCacheHtml;
static uint32_t lastScanMs = 0;
static bool scanRunning = false;
static void setupWeb() {
  const char* hdrs[] = {"Cookie", "X-Requested-With", "Content-Length",
                        "X-XoAds-Client-IP"};
  server.collectHeaders(hdrs, 4);
  server.on("/", HTTP_GET, []() {
    server.sendHeader("Cache-Control", "no-store");
    server.sendHeader("X-Content-Type-Options", "nosniff");
    if (setupMode || (recoveryAp && !authed())) {
      // First setup (virgin board) or Wi-Fi recovery. On a configured
      // board the form demands the current admin password (see /setup);
      // the panel/API stay locked until login. Scan is async + cached:
      // a synchronous scan on every GET leaked neighbor SSIDs, stalled
      // the portal and kicked clients off-channel.
      if (!scanRunning && millis() - lastScanMs > 60000) {
        lastScanMs = millis();
        scanRunning = WiFi.scanNetworks(true) == WIFI_SCAN_RUNNING;
      }
      if (scanRunning) {
        int n = WiFi.scanComplete();
        if (n >= 0) {
          scanRunning = false;
          scanCacheHtml = "";
          for (int i = 0; i < n && i < 20; i++) {
            String ssid = htmlEsc(WiFi.SSID(i));
            scanCacheHtml += "<option value=\"" + ssid + "\">" + ssid + "</option>";
          }
          WiFi.scanDelete();
        }
      }
      String html = FPSTR(kSetupHtml);
      html.replace("%NETS%", scanCacheHtml);
      long apLeftMin = 30 - (long)((millis() - apOpenedMs) / 60000);
      if (apLeftMin < 0) apLeftMin = 0;
      html.replace("%APLEFT%", String(apLeftMin));
      server.send(200, "text/html", html);
    } else {
      // Gzipped panel (tools/gzip_webui.py): ~19.6 KB less flash.
      server.sendHeader("Content-Encoding", "gzip");
      server.send_P(200, "text/html", (const char*)kIndexHtmlGz,
                    kIndexHtmlGzLen);
    }
  });
  server.on("/setup", HTTP_POST, []() {
    if (!setupMode && !recoveryAp) { server.send(403, "text/plain", "already configured"); return; }
    String ssid = server.arg("ssid");
    String newPass = server.arg("apass");
    String sip = server.arg("sip"), gw = server.arg("gw");
    auto bad = [](const char* msg) {
      server.send(400, "text/html", String("<meta charset=utf-8><p>") + msg + "</p>");
    };
    // Byte limits (802.11 SSID = 32 bytes, WPA passphrase = 63 bytes);
    // UTF-8 accents are welcome and count by bytes, consistently with
    // the panel login — a password created here must always log in.
    if (!ssid.length() || !xoads::validUtf8(ssid.c_str(), 32)) {
      bad("Informe o nome da rede (até 32 bytes, acentos ok) / Enter the network name (32 bytes max)."); return;
    }
    if (!xoads::validUtf8(server.arg("wpass").c_str(), 63)) {
      bad("Senha do Wi-Fi longa demais / Wi-Fi password too long."); return;
    }
    if (newPass.length() &&
        (!xoads::validUtf8(newPass.c_str(), 128) ||
         server.arg("apass2") != newPass)) {
      bad("Senha de administrador inválida ou confirmação diferente / "
          "Invalid admin password or confirmation mismatch."); return;
    }
    if (sip.length() || gw.length()) {
      if (!xoads::validIPv4(sip.c_str()) || !xoads::validIPv4(gw.c_str()) ||
          !xoads::validNetmask(cfg.netmask.c_str())) {
        bad("IP fixo e gateway precisam ser válidos juntos / Static IP and gateway must both be valid.");
        return;
      }
    }
    if (configured()) {
      IPAddress client = clientIp();
      if (!loginRateOk(client)) { server.send(429, "text/plain", "rate"); return; }
      if (!checkPassword(server.arg("curpass"))) {
        loginFailed(client);
        server.send(401, "text/html",
                    "<meta charset=utf-8><p>Senha de administrador incorreta / "
                    "Wrong admin password.</p>");
        return;
      }
      if (newPass.length() && newPass.length() < 8) {
        bad("Nova senha: mínimo 8 caracteres / New password: 8+ characters."); return;
      }
    } else if (newPass.length() < 8) {
      bad("Senha de administrador: mínimo 8 caracteres / Admin password: 8+ characters.");
      return;
    }
    Config before = cfg;
    cfg.ssid = ssid;
    cfg.wifiPass = server.arg("wpass");
    if (newPass.length()) cfg.adminHash = hashPassword(newPass);
    cfg.staticIp = sip;
    cfg.gateway = gw;
    if (!saveConfig()) {
      cfg = before;  // RAM must not diverge from NVS on save failure
      server.send(500, "text/html",
                  "<meta charset=utf-8><p>Falha ao salvar / Save failed.</p>");
      return;
    }
    server.send(200, "text/html",
                "<meta charset=utf-8><p>Salvo. Reiniciando… aponte o DNS do roteador "
                "para o IP deste aparelho e acesse http://xoads.local / Saved. Rebooting…</p>");
    pendingRestartMs = millis() + 1500;
  });
  for (const char* p : {"/generate_204", "/hotspot-detect.html", "/ncsi.txt", "/connecttest.txt"})
    server.on(p, HTTP_GET, []() {
      if (!setupMode && !recoveryAp) { server.send(404, "text/plain", "not found"); return; }
      server.sendHeader("Location", "http://192.168.4.1/");
      server.send(302, "text/plain", "");
    });
  server.on("/healthz", HTTP_GET, []() {
    server.send(200, "text/plain", "ok\n");  // no uptime/stats leak
  });
  server.on("/api/login", HTTP_POST, []() {
    if (!requireCsrf()) return;
    IPAddress client = clientIp();
    if (!loginRateOk(client)) {
      server.send(429, "application/json",
                  "{\"ok\":false,\"code\":\"rate_limited\"}");
      return;
    }
    static const char* kAllowed[] = {"password"};
    String pw;
    int n = parseBody(kAllowed, 1);
    if (n < 0 || !bodyStr(n, "password", pw) ||
        !configured() || !checkPassword(pw)) {
      loginFailed(client);
      server.send(401, "application/json",
                  "{\"ok\":false,\"code\":\"wrong_password\"}");
      return;
    }
    LoginSlot* s = loginSlot(client, true);
    if (s) s->fails = 0;  // success clears this client's counter
    sessionToken = randomHex(16);  // 128 bits from the hardware RNG
    sessionExpiryMs = millis() + 12UL * 3600000UL;
    server.sendHeader("Set-Cookie",
                      "session=" + sessionToken + "; Path=/; HttpOnly; SameSite=Strict");
    sendCode(true, "saved", "OK");
  });
  server.on("/api/logout", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    sessionToken = "";
    sessionExpiryMs = 0;
    server.sendHeader("Set-Cookie", "session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
    sendCode(true, "saved", "OK");
  });
  server.on("/api/change-admin", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    static const char* kAllowed[] = {"current", "new"};
    int n = parseBody(kAllowed, 2);
    String cur, nw;
    if (n < 0 || !bodyStr(n, "current", cur) || !bodyStr(n, "new", nw) ||
        nw.length() < 8 || !xoads::validUtf8(nw.c_str(), 128)) {
      sendCode(false, "invalid_config", "Senha nova: mínimo 8 / New password: 8+.");
      return;
    }
    IPAddress client = clientIp();
    if (!loginRateOk(client)) {
      sendCode(false, "rate_limited", "Aguarde / Wait.");
      return;
    }
    if (!checkPassword(cur)) {
      loginFailed(client);
      sendCode(false, "wrong_password", "Senha atual incorreta / Wrong current password.");
      return;
    }
    String oldHash = cfg.adminHash;
    cfg.adminHash = hashPassword(nw);
    if (!saveConfig()) {
      cfg.adminHash = oldHash;
      sendCode(false, "invalid_config", storageError); return;
    }
    sessionToken = "";  // force re-login everywhere
    sendCode(true, "password_changed", "Senha alterada; entre de novo / Password changed; log in again.");
  });
  server.on("/api/change-wifi", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    static const char* kAllowed[] = {"ssid", "password"};
    int n = parseBody(kAllowed, 2);
    String ssid, pw;
    if (n < 0 || !bodyStr(n, "ssid", ssid) || !bodyStr(n, "password", pw) ||
        !ssid.length() || !xoads::validUtf8(ssid.c_str(), 32) ||
        !xoads::validUtf8(pw.c_str(), 63)) {
      sendCode(false, "invalid_config", "SSID/senha inválidos / Invalid SSID/password.");
      return;
    }
    Config before = cfg;
    cfg.ssid = ssid;
    cfg.wifiPass = pw;
    if (!saveConfig()) {
      cfg = before;
      sendCode(false, "invalid_config", storageError); return;
    }
    sendCode(true, "wifi_saved", "Wi-Fi salvo; reiniciando / Wi-Fi saved; rebooting.");
    pendingRestartMs = millis() + 1500;
  });
  server.on("/api/status", HTTP_GET, []() {
    if (!requireAuth()) return;
    if (!setupMode && WiFi.status() == WL_CONNECTED) checkForUpdate();
    String err = storageError.length() ? storageError : String(gBlocklist.storageError());
    String j = "{\"version\":\"" FW_VERSION "\"";
    j += ",\"protection\":" + String(protectionActive() ? "true" : "false");
    j += ",\"total\":" + String((unsigned long long)stats.total);
    j += ",\"blocked\":" + String((unsigned long long)stats.blocked);
    j += ",\"cached\":" + String((unsigned long long)stats.cached);
    j += ",\"servfail\":" + String((unsigned long long)stats.servfail);
    j += ",\"listCount\":" + String(gBlocklist.count());
    j += ",\"uptimeSec\":" + String((millis() - bootMs) / 1000);
    j += ",\"freeHeap\":" + String(ESP.getFreeHeap());
    j += ",\"ip\":\"" + WiFi.localIP().toString() + "\"";
    j += ",\"up1\":\"" + jsonEsc(cfg.upstream1) + "\",\"up2\":\"" + jsonEsc(cfg.upstream2) + "\"";
    j += ",\"doh\":" + String(cfg.useDoH ? "true" : "false");
    j += ",\"dohstrict\":" + String(cfg.dohStrict ? "true" : "false");
    j += ",\"dohurl\":\"" + jsonEsc(cfg.dohUrl) + "\"";
    j += ",\"bmode\":" + String(cfg.blockMode);
    j += ",\"safes\":" + String(cfg.safeSearch ? "true" : "false");
    j += ",\"qlog\":" + String(cfg.queryLog ? "true" : "false");
    j += ",\"allow\":\"" + jsonEsc(cfg.allowList) + "\"";
    j += ",\"block\":\"" + jsonEsc(cfg.blockList) + "\"";
    j += ",\"local\":\"" + jsonEsc(cfg.localRecords) + "\"";
    j += ",\"blurl\":\"" + jsonEsc(cfg.blocklistUrl) + "\"";
    j += ",\"cats\":" + String(cfg.cats);
    j += ",\"rebind\":" + String(cfg.rebind ? "true" : "false");
    j += ",\"rssi\":" + String(WiFi.RSSI());
    j += ",\"ssid\":\"" + jsonEsc(WiFi.SSID()) + "\"";
    j += ",\"upLatencyMs\":" + String(upstreamLatencyMs);
    unsigned long blUpdated = 0;
    if (prefs.begin("xoads", true)) {
      blUpdated = prefs.getULong("blupdated", 0);
      prefs.end();
    }
    j += ",\"listUpdated\":" + String(blUpdated);
    j += ",\"updateVersion\":\"" + jsonEsc(updateVersion) + "\"";
    j += ",\"updateUrl\":\"" + jsonEsc(updateUrl) + "\"";
    j += ",\"storageError\":\"" + jsonEsc(err) + "\"";
    j += ",\"ipv6Dns\":false,\"ipv6DnsNote\":\"no-ipv6-listener\"";
    j += ",\"log\":[";
    bool first = true;
    if (cfg.queryLog) {
      for (int i = 0; i < 32; i++) {
        const LogEntry& e = queryLogRing[(logHead + 31 - i) % 32];
        if (!e.domain[0]) continue;
        if (!first) j += ",";
        first = false;
        j += "{\"d\":\"" + jsonEsc(e.domain) + "\",\"b\":" + String(e.blocked ? "true" : "false") +
             ",\"c\":" + String(e.clientLast) + "}";
        if (j.length() > 6000) break;
      }
    }
    j += "]}";
    sendJson(j);
  });
  // Shared config validation for /api/config and /api/restore. Restore
  // requires every field (missing fields must not silently disable
  // protections); config applies only present fields.
  // Returns nullptr on success or the offending field name, so a
  // refused legacy backup tells the owner exactly what to fix instead
  // of failing silently (migration hardening must not be a mystery).
  auto applyConfig = [](int n, bool requireAll) -> const char* {
    String up1 = cfg.upstream1, up2 = cfg.upstream2, dohurl = cfg.dohUrl;
    String blurl = cfg.blocklistUrl, allowRaw = cfg.allowList;
    String blockRaw = cfg.blockList, local = cfg.localRecords;
    String sip = cfg.staticIp, gw = cfg.gateway, mask = cfg.netmask;
    bool doh = cfg.useDoH, dohStrict = cfg.dohStrict;
    bool safes = cfg.safeSearch, rebind = cfg.rebind;
    bool qlog = cfg.queryLog;
    long bmode = cfg.blockMode, cats = cfg.cats;
    auto needStr = [&](const char* key, String& dst) {
      if (hasField(n, key)) return bodyStr(n, key, dst);
      return !requireAll;
    };
    auto needBool = [&](const char* key, bool& dst) {
      if (hasField(n, key)) return bodyBool(n, key, dst);
      return !requireAll;
    };
    auto needNum = [&](const char* key, long& dst) {
      if (hasField(n, key)) return bodyNum(n, key, dst);
      return !requireAll;
    };
    if (!needStr("up1", up1)) return "up1";
    if (!needStr("up2", up2)) return "up2";
    if (!needStr("dohurl", dohurl)) return "dohurl";
    if (!needStr("blurl", blurl)) return "blurl";
    if (!needStr("allow", allowRaw)) return "allow";
    if (!needStr("block", blockRaw)) return "block";
    if (!needStr("local", local)) return "local";
    if (!needBool("doh", doh)) return "doh";
    // dohstrict is new in 1.1.1: legacy backups simply lack it.
    if (hasField(n, "dohstrict") && !bodyBool(n, "dohstrict", dohStrict))
      return "dohstrict";
    if (!needBool("safes", safes)) return "safes";
    if (!needBool("rebind", rebind)) return "rebind";
    if (!needBool("qlog", qlog)) return "qlog";
    if (!needNum("bmode", bmode)) return "bmode";
    if (!needNum("cats", cats)) return "cats";
    if (requireAll) {
      if (!needStr("staticIp", sip)) return "staticIp";
      if (!needStr("gateway", gw)) return "gateway";
      if (!needStr("netmask", mask)) return "netmask";
    }
    char allowNorm[512], blockNorm[512];
    IPAddress ownIp = WiFi.localIP();
    auto upstreamOk = [&](const String& u) {
      if (!xoads::validUpstreamIPv4(u.c_str())) return false;
      IPAddress ip;
      return !(ip.fromString(u) && ownIp != IPAddress(0, 0, 0, 0) && ip == ownIp);
    };
    if (!upstreamOk(up1)) return "up1";
    if (!upstreamOk(up2)) return "up2";
    if ((doh || dohurl.length()) && !xoads::validHttpsUrl(dohurl.c_str()))
      return "dohurl";
    if (blurl.length() && !xoads::validHttpsUrl(blurl.c_str())) return "blurl";
    if (!xoads::normalizeDomainList(allowRaw.c_str(), allowNorm, sizeof(allowNorm)))
      return "allow";
    if (!xoads::normalizeDomainList(blockRaw.c_str(), blockNorm, sizeof(blockNorm)))
      return "block";
    if (!validLocalRecords(local)) return "local";
    if (bmode < 0 || bmode > 1) return "bmode";
    if (cats < 0 || cats > 0x3F) return "cats";
    if ((sip.length() || gw.length()) &&
        (!xoads::validIPv4(sip.c_str()) || !xoads::validIPv4(gw.c_str()) ||
         !xoads::validNetmask(mask.c_str())))
      return "staticIp";
    Config before = cfg;
    cfg.upstream1 = up1; cfg.upstream2 = up2;
    cfg.useDoH = doh; cfg.dohStrict = dohStrict; cfg.dohUrl = dohurl;
    cfg.blockMode = (uint8_t)bmode;
    cfg.safeSearch = safes; cfg.rebind = rebind;
    if (cfg.queryLog && !qlog) {  // turning log off erases the ring
      memset(queryLogRing, 0, sizeof(queryLogRing));
      logHead = 0;
    }
    cfg.queryLog = qlog;
    cfg.cats = (uint8_t)cats;
    cfg.allowList = allowNorm; cfg.blockList = blockNorm;
    cfg.localRecords = local; cfg.blocklistUrl = blurl;
    if (requireAll) { cfg.staticIp = sip; cfg.gateway = gw; cfg.netmask = mask; }
    if (!saveConfig()) { cfg = before; return "storage"; }
    cacheClear();  // upstream/list/category changes invalidate answers
    return nullptr;
  };
  server.on("/api/config", HTTP_POST, [applyConfig]() {
    if (!requireAuth() || !requireCsrf()) return;
    static const char* kAllowed[] = {"up1", "up2", "doh", "dohstrict",
                                     "dohurl", "bmode", "safes", "rebind",
                                     "qlog", "cats", "allow", "block",
                                     "local", "blurl"};
    int n = parseBody(kAllowed, 14);
    const char* badField = n < 0 ? "json" : applyConfig(n, false);
    if (badField) {
      sendCode(false, "invalid_config",
               String("Configuração inválida no campo '") + badField +
               "' — confira IPs públicos, URLs HTTPS e listas / "
               "Invalid settings in field '" + badField + "'.");
      return;
    }
    sendCode(true, "saved", "Configuração salva / Settings saved.");
  });
  server.on("/api/pause", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    static const char* kAllowed[] = {"minutes"};
    int n = parseBody(kAllowed, 1);
    long minutes = 5;
    if (n < 0 || (hasField(n, "minutes") && !bodyNum(n, "minutes", minutes)) ||
        minutes < 1 || minutes > 1440) {
      sendCode(false, "invalid_config", "Minutos inválidos / Invalid minutes.");
      return;
    }
    cfg.pauseUntilMs = millis() + minutes * 60000UL;
    sendCode(true, "paused", "Pausado por " + String(minutes) + " min.");
  });
  server.on("/api/resume", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    cfg.pauseUntilMs = 0;
    bool oldProt = cfg.protection;
    cfg.protection = true;
    if (!saveConfig()) {
      cfg.protection = oldProt;
      sendCode(false, "invalid_config", storageError); return;
    }
    sendCode(true, "resumed", "Proteção ativa / Protection active.");
  });
  server.on("/api/update-list", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    if (millis() - lastListUpdateMs < 30000) {
      sendCode(false, "rate_limited", "Aguarde 30 s / Wait 30 s.");
      return;
    }
    lastListUpdateMs = millis();
    String msg;
    const char* code = "list_invalid";
    bool ok = downloadBlocklist(msg, &code);
    sendCode(ok, code, msg);
  });
  server.on("/api/upload-list", HTTP_POST,
    []() {
      if (!requireAuth()) return;
      if (!listUploadStarted) {
        sendCode(false, "list_invalid", "Nenhum arquivo recebido / No file received.");
        return;
      }
      listUploadStarted = false;
      if (listUploadTooBig) {
        LittleFS.remove(gBlocklist.inactivePath());
        sendCode(false, "too_large",
                 "Arquivo grande demais (limite de domínios); lista anterior mantida / "
                 "File too large; previous list kept.");
        return;
      }
      if (!listUploadOk || !gBlocklist.activateFile(gBlocklist.inactivePath())) {
        LittleFS.remove(gBlocklist.inactivePath());
        sendCode(false, "list_invalid",
                 "Arquivo inválido (CRC/formato); lista anterior mantida / Invalid file.");
        return;
      }
      cacheClear();
      sendCode(true, "list_updated",
               "Blocklist instalada: " + String(gBlocklist.count()) + " domínios.");
    },
    []() {
      if (!authed() || server.header("X-Requested-With") != "fetch") return;
      HTTPUpload& up = server.upload();
      if (up.status == UPLOAD_FILE_START) {
        esp_task_wdt_reset();
        listUploadStarted = true;
        listUploadOk = false;
        listUploadTooBig = false;
        listUploadBytes = 0;
        LittleFS.remove(gBlocklist.inactivePath());
        listUploadFile = LittleFS.open(gBlocklist.inactivePath(), "w");
        listUploadOk = (bool)listUploadFile;
      } else if (up.status == UPLOAD_FILE_WRITE) {
        esp_task_wdt_reset();
        listUploadBytes += up.currentSize;
        if (listUploadBytes > 16 + (size_t)BLOCKLIST_MAX_DOMAINS * 8) {
          listUploadTooBig = true;
          listUploadOk = false;
        } else if (listUploadFile) {
          if (listUploadFile.write(up.buf, up.currentSize) != up.currentSize)
            listUploadOk = false;
        }
      } else if (up.status == UPLOAD_FILE_END) {
        if (listUploadFile) listUploadFile.close();
      } else if (up.status == UPLOAD_FILE_ABORTED) {
        if (listUploadFile) listUploadFile.close();
        LittleFS.remove(gBlocklist.inactivePath());
        listUploadOk = false;
        listUploadStarted = false;
      }
    });
  server.on("/api/allow-domain", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    static const char* kAllowed[] = {"domain"};
    int n = parseBody(kAllowed, 1);
    String d;
    char norm[256];
    if (n < 0 || !bodyStr(n, "domain", d) ||
        !dnsutil::normalizeDomain(d.c_str(), norm, sizeof(norm))) {
      sendCode(false, "domain_invalid", "Domínio inválido / Invalid domain.");
      return;
    }
    if (!listExactMatch(cfg.allowList, norm)) {
      String next = cfg.allowList.length() ? cfg.allowList + "," + norm : String(norm);
      if (next.length() > 511) {
        sendCode(false, "too_large", "Allowlist cheia / Allowlist full.");
        return;
      }
      String oldAllow = cfg.allowList;
      cfg.allowList = next;
      if (!saveConfig()) {
        cfg.allowList = oldAllow;
        sendCode(false, "invalid_config", storageError); return;
      }
      cacheClear();
    }
    sendCode(true, "domain_allowed", String(norm) + " liberado / allowed.");
  });
  server.on("/api/selftest", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    static const char* kAllowed[] = {"lang"};
    int n = parseBody(kAllowed, 1);
    String lang;
    bool en = n >= 0 && bodyStr(n, "lang", lang) && lang == "en";
    long lat = measureUpstreamLatency();
    String j = "{\"ok\":true,\"lines\":[";
    auto line = [&](const String& txt, bool first) {
      if (!first) j += ",";
      j += "\"" + jsonEsc(txt) + "\"";
    };
    line(String(WiFi.status() == WL_CONNECTED ? "✅ " : "❌ ") +
         "Wi-Fi " + WiFi.SSID() + " (" + String(WiFi.RSSI()) + " dBm)", true);
    line(String(lat >= 0 ? "✅ " : "❌ ") + "Upstream " + cfg.upstream1 +
         (lat >= 0 ? " — " + String(lat) + " ms"
                   : (en ? " — no answer" : " — sem resposta")), false);
    line(String(gBlocklist.count() ? "✅ " : "⚠️ ") +
         (en ? "Blocklist: " : "Blocklist: ") + String(gBlocklist.count()) +
         (en ? " domains" : " domínios") +
         (gBlocklist.count() ? "" : (en ? " (seed list only — upload blocklist.bin)"
                                        : " (só lista semente — envie o blocklist.bin)")), false);
    line("✅ " + String(en ? "Free heap: " : "Heap livre: ") +
         String(ESP.getFreeHeap() / 1024) + " KB", false);
    line(String(protectionActive() ? "✅ " : "⚠️ ") +
         (en ? (protectionActive() ? "Protection active" : "Protection paused")
             : (protectionActive() ? "Proteção ativa" : "Proteção pausada")), false);
    j += "]}";
    sendJson(j);
  });
  server.on("/api/backup", HTTP_GET, []() {
    if (!requireAuth()) return;
    sendJson(backupJson());
  });
  server.on("/api/restore", HTTP_POST, [applyConfig]() {
    if (!requireAuth() || !requireCsrf()) return;
    static const char* kAllowed[] = {"app", "version", "up1", "up2", "doh",
                                     "dohstrict", "dohurl", "bmode", "safes",
                                     "rebind", "qlog", "cats", "allow",
                                     "block", "local", "blurl", "staticIp",
                                     "gateway", "netmask"};
    int n = parseBody(kAllowed, 19);
    String app;
    const char* badField = nullptr;
    if (n < 0 || !bodyStr(n, "app", app) || app != "xoads")
      badField = "app";
    else
      badField = applyConfig(n, true);
    if (badField) {
      sendCode(false, "backup_invalid",
               String("Backup recusado no campo '") + badField +
               "' (backups antigos podem ter upstream privado, URL com "
               "credencial/fragmento, lista longa ou registro público) / "
               "Backup refused in field '" + badField + "'.");
      return;
    }
    sendCode(true, "backup_restored", "Backup restaurado / Backup restored.");
  });
  server.on("/api/reboot", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    sendCode(true, "rebooting", "Reiniciando… / Rebooting…");
    pendingRestartMs = millis() + 1200;
  });
  server.on("/api/factory-reset", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    sendCode(true, "rebooting", "Resetando… / Resetting…");
    pendingRestartMs = millis() + 1200;
    // factoryReset runs from loop via pendingRestartMs + flag below
    factoryResetPending = true;
  });
  // OTA: login + CSRF header; version read from the IMAGE (embedded
  // marker scanned across the stream + esp_app_desc magic at offset
  // 32), never from the file name; factory images and unreadable or
  // older versions are refused; an old partition table is refused
  // with reflash instructions. Every Update.* return is honored and
  // an empty/invalid upload never reboots. No cryptographic signature
  // (documented residual: admin password holder can install firmware).
  static bool otaStarted = false, otaOk = false, otaRefused = false;
  static const char* otaRefuseCode = "ota_invalid";
  static size_t otaBytes = 0;
  static char otaScanTail[64];
  static size_t otaScanTailLen = 0;
  static char otaImageVersion[16];
  server.on("/api/ota", HTTP_POST,
    []() {
      if (!requireAuth()) return;
      if (server.header("X-Requested-With") != "fetch") {
        server.send(403, "application/json", "{\"ok\":false,\"code\":\"csrf\"}");
        return;
      }
      if (otaRefused) {
        sendCode(false, otaRefuseCode,
                 strcmp(otaRefuseCode, "partition_migration") == 0
                     ? "Tabela de partições antiga: regrave pelo instalador do "
                       "site/USB uma vez (apaga Wi-Fi, senha e blocklist) / "
                       "Old partition table: reflash via site installer/USB once."
                     : "OTA recusado (versão menor, factory ou imagem "
                       "ilegível) / OTA refused.");
        return;
      }
      if (!otaStarted || !otaOk || otaBytes == 0) {
        sendCode(false, "ota_invalid", "Nenhum firmware válido recebido / No valid firmware.");
        return;
      }
      sendCode(true, "ota_ok", "OTA OK, reiniciando… / OTA OK, rebooting…");
      pendingRestartMs = millis() + 1500;
    },
    []() {
      if (!authed() || server.header("X-Requested-With") != "fetch") return;
      HTTPUpload& up = server.upload();
      if (up.status == UPLOAD_FILE_START) {
        esp_task_wdt_reset();
        otaStarted = true; otaOk = false; otaRefused = false; otaBytes = 0;
        otaScanTailLen = 0; otaImageVersion[0] = 0;
        otaRefuseCode = "ota_invalid";
        // Old partition table (slot 0x150000): OTA would silently keep
        // it on the classic ESP32 and break the next update. Refuse
        // with instructions instead, on both chips.
        const esp_partition_t* slot = esp_partition_find_first(
            ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_APP_OTA_0, nullptr);
        if (!slot || slot->size != 0x160000) {
          otaRefused = true;
          otaRefuseCode = "partition_migration";
          return;
        }
        if (!Update.begin(UPDATE_SIZE_UNKNOWN)) otaRefused = true;
      } else if (up.status == UPLOAD_FILE_WRITE) {
        esp_task_wdt_reset();
        pollDnsUdp(); pollUpstream(); pollPendingTimeouts();
        if (otaRefused) return;
        if (otaBytes == 0) {
          // App image only: 0xE9 header + esp_app_desc magic at 32.
          // A factory image starts with the bootloader, so its desc
          // is not at 32 and it is refused here.
          static const uint8_t kDescMagic[4] = {0x32, 0x54, 0xCD, 0xAB};
          if (up.currentSize < 36 || up.buf[0] != 0xE9 ||
              memcmp(up.buf + 32, kDescMagic, 4) != 0) {
            otaRefused = true;
            Update.abort();
            return;
          }
        }
        // Scan for XOADS_FW_VERSION=x.y.z; across chunk boundaries.
        if (!otaImageVersion[0]) {
          static uint8_t window[64 + 1436];
          memcpy(window, otaScanTail, otaScanTailLen);
          size_t wlen = otaScanTailLen + up.currentSize;
          if (wlen > sizeof(window)) wlen = sizeof(window);
          memcpy(window + otaScanTailLen, up.buf,
                 wlen - otaScanTailLen);
          // Binary-safe scan (strstr stopped at the first NUL and
          // refused genuine images).
          xoads::scanFwVersionMarker(window, wlen, otaImageVersion,
                                     sizeof(otaImageVersion));
          otaScanTailLen = wlen < 48 ? wlen : 48;
          memcpy(otaScanTail, window + wlen - otaScanTailLen, otaScanTailLen);
        }
        otaBytes += up.currentSize;
        if (Update.write(up.buf, up.currentSize) != up.currentSize) {
          otaRefused = true;
          Update.abort();
        }
      } else if (up.status == UPLOAD_FILE_END) {
        int parsed[3];
        if (!otaRefused &&
            (!otaImageVersion[0] ||
             !xoads::parseVersion(otaImageVersion, parsed) ||
             xoads::compareVersion(otaImageVersion, FW_VERSION) < 0)) {
          otaRefused = true;  // unreadable or older: never install
          otaRefuseCode = "downgrade_refused";
          Update.abort();
          otaOk = false;
          return;
        }
        if (!otaRefused) otaOk = Update.end(true) && !Update.hasError();
      } else if (up.status == UPLOAD_FILE_ABORTED) {
        Update.abort();
        otaOk = false;
      }
    });
  server.on("/metrics", HTTP_GET, []() {
    if (!requireAuth()) return;
    String m;
    m += "xoads_queries_total " + String((unsigned long long)stats.total) + "\n";
    m += "xoads_blocked_total " + String((unsigned long long)stats.blocked) + "\n";
    m += "xoads_cached_total " + String((unsigned long long)stats.cached) + "\n";
    m += "xoads_servfail_total " + String((unsigned long long)stats.servfail) + "\n";
    m += "xoads_list_domains " + String(gBlocklist.count()) + "\n";
    m += "xoads_free_heap_bytes " + String(ESP.getFreeHeap()) + "\n";
    server.send(200, "text/plain", m);
  });
  server.onNotFound([]() {
    if (setupMode || recoveryAp) {
      server.sendHeader("Location", "http://192.168.4.1/");
      server.send(302, "text/plain", "");
    } else server.send(404, "text/plain", "not found");
  });
  server.begin();
  httpProxy.begin();
  httpProxy.setNoDelay(true);
}

// ------------------------------------------------------------ boot / loop --
// The device NEVER gives up on the home Wi-Fi: a slow router after a
// power cut must not strand the house without DNS. Setup/recovery AP
// runs alongside STA retries and closes itself once connected.
static bool staUp = false;
static bool captiveRunning = false;
static bool mdnsRunning = false;
static IPAddress lastIp;
static uint32_t apClosedMs = 0;  // recovery AP reopen cycle
static uint32_t lastStaAttemptMs = 0;
static uint32_t wifiDownSince = 0;

static bool wifiValid() {
  return WiFi.status() == WL_CONNECTED &&
         WiFi.localIP() != IPAddress(0, 0, 0, 0) &&
         WiFi.gatewayIP() != IPAddress(0, 0, 0, 0);
}
static void startAp(bool recovery) {
  WiFi.mode(WIFI_AP_STA);
  for (int attempt = 0; attempt < 3; attempt++) {
    if (WiFi.softAP(SETUP_AP_SSID, SETUP_AP_PASS)) break;
    delay(200);
  }
  if (!captiveRunning) {
    captiveDns.setErrorReplyCode(DNSReplyCode::NoError);
    captiveDns.start(53, "*", WiFi.softAPIP());
    captiveRunning = true;
  }
  if (recovery) recoveryAp = true; else setupMode = true;
  apOpenedMs = millis();
  apClosedMs = 0;
  Serial.printf("%s AP '%s' -> http://192.168.4.1 (STA segue tentando)\n",
                recovery ? "Recovery" : "Setup", SETUP_AP_SSID);
}
static void stopAp() {
  if (captiveRunning) { captiveDns.stop(); captiveRunning = false; }
  WiFi.softAPdisconnect(true);
  WiFi.mode(WIFI_STA);
  setupMode = false;
  recoveryAp = false;
}
static void beginSta() {
  WiFi.setHostname(DEVICE_HOSTNAME);
  WiFi.setAutoReconnect(true);
  WiFi.setSleep(false);
  IPAddress ip, gw, mask, dns1, dns2;
  dns1.fromString(cfg.upstream1);
  dns2.fromString(cfg.upstream2);
  if (cfg.staticIp.length() && ip.fromString(cfg.staticIp) &&
      gw.fromString(cfg.gateway) && mask.fromString(cfg.netmask)) {
    if (!WiFi.config(ip, gw, mask, dns1, dns2))
      Serial.println("WiFi.config (IP fixo) recusado; tentando DHCP.");
  }
  WiFi.begin(cfg.ssid.c_str(), cfg.wifiPass.c_str());
  lastStaAttemptMs = millis();
}
static void onStaUp() {
  staUp = true;
  wifiDownSince = 0;
  lastIp = WiFi.localIP();
  // The device's OWN name resolution must not go through the router
  // relaying back to this ESP (deadlock): pin DNS to the upstreams.
  IPAddress dns1, dns2;
  dns1.fromString(cfg.upstream1);
  dns2.fromString(cfg.upstream2);
  WiFi.config(WiFi.localIP(), WiFi.gatewayIP(), WiFi.subnetMask(), dns1, dns2);
  configTime(-3 * 3600, 0, "216.239.35.0", "162.159.200.1", "pool.ntp.org");
  if (setupMode || recoveryAp) stopAp();
  if (!dnsRunning) {
    dnsUdp.begin(DNS_PORT);
    upstreamUdp.begin(0);
    dnsTcp.begin();
    dnsTcp.setNoDelay(true);
    dnsRunning = true;
  }
  if (mdnsRunning) MDNS.end();
  mdnsRunning = MDNS.begin(DEVICE_HOSTNAME);
  if (mdnsRunning) {
    MDNS.addService("http", "tcp", 80);
    MDNS.addService("domain", "udp", 53);
  }
  Serial.printf("Wi-Fi OK, IP %s — aponte o DNS do roteador para cá\n",
                WiFi.localIP().toString().c_str());
}
static void onStaDown() {
  staUp = false;
  if (dnsRunning) {
    dnsUdp.stop();
    upstreamUdp.stop();
    dnsTcp.stop();
    dnsRunning = false;
  }
  if (mdnsRunning) { MDNS.end(); mdnsRunning = false; }
  for (auto& p : pending) p.active = false;
}

void setup() {
  Serial.begin(115200);
  bootMs = millis();
  // Direct GPIO config: Arduino pinMode pulls the RMT driver (~10 KB)
  // into the C3 image for a button and an LED.
  gpio_config_t btn = {};
  btn.pin_bit_mask = 1ULL << PIN_BOOT_BUTTON;
  btn.mode = GPIO_MODE_INPUT;
  btn.pull_up_en = GPIO_PULLUP_ENABLE;
  gpio_config(&btn);
  gpio_config_t led = {};
  led.pin_bit_mask = 1ULL << PIN_STATUS_LED;
  led.mode = GPIO_MODE_OUTPUT;
  gpio_config(&led);
  esp_task_wdt_config_t wdt = {.timeout_ms = 30000, .idle_core_mask = 0,
                               .trigger_panic = true};
  if (esp_task_wdt_init(&wdt) != ESP_OK)
    esp_task_wdt_reconfigure(&wdt);
  esp_task_wdt_add(nullptr);

  loadConfig();
  loadStats();
  if (!gBlocklist.begin() && !storageError.length())
    storageError = gBlocklist.storageError();
  Serial.printf("Xô Ads v%s (%s) — blocklist: %lu domínios\n", FW_VERSION, kFwMarker,
                (unsigned long)gBlocklist.count());

  WiFi.mode(WIFI_AP_STA);
  if (!cfg.ssid.length() || !configured()) {
    startAp(false);  // virgin: setup only, API locked (see authed())
  } else {
    beginSta();
    uint32_t deadline = millis() + 15000;  // fast path only
    while (!wifiValid() && (int32_t)(millis() - deadline) < 0) {
      esp_task_wdt_reset();
      delay(200);
    }
    if (wifiValid()) onStaUp();
    else {
      // Router may still be booting: recovery AP for the owner, STA
      // retries forever in loop() and takes over when it connects.
      wifiDownSince = millis();
      startAp(true);
      beginSta();
    }
  }
  setupWeb();
  lastStatsPersist = millis();
}

static uint32_t lastWifiCheck = 0, lastListCheck = 0, lastListAttempt = 0;
static uint32_t buttonDownSince = 0, lastLedToggle = 0;
static bool ledOn = false, appMarkedValid = false;

void loop() {
  esp_task_wdt_reset();
  if (pendingRestartMs && (int32_t)(millis() - pendingRestartMs) >= 0 &&
      proxy.state == 0) {
    if (factoryResetPending) factoryReset();
    persistStats();
    ESP.restart();
  }
  pollHttpProxy();
  server.handleClient();
  if (captiveRunning) captiveDns.processNextRequest();
  int dnsWork = 0;
  if (staUp) {
    dnsWork += pollDnsUdp();
    dnsWork += pollUpstream();
    pollPendingTimeouts();
    pollDnsTcp();
  }
  uint32_t now = millis();

  // LED state machine (no blocking delay): slow blink in setup/recovery,
  // 30 ms pulse each second when healthy.
  if (setupMode || recoveryAp) {
    if (now - lastLedToggle >= 600) {
      lastLedToggle = now;
      ledOn = !ledOn;
      gpio_set_level((gpio_num_t)PIN_STATUS_LED, (ledOn != (LED_ACTIVE_LOW != 0)) ? 1 : 0);
    }
  } else if (now - lastLedToggle >= 1000) {
    lastLedToggle = now;
    gpio_set_level((gpio_num_t)PIN_STATUS_LED, LED_ACTIVE_LOW ? 0 : 1);
  } else if (now - lastLedToggle >= 30) {
    gpio_set_level((gpio_num_t)PIN_STATUS_LED, LED_ACTIVE_LOW ? 1 : 0);
  }
  // BOOT held 5 s (after 15 s uptime, so power-on handling cannot wipe
  // the device) = factory reset.
  if (now - bootMs > 15000 && gpio_get_level((gpio_num_t)PIN_BOOT_BUTTON) == 0) {
    if (!buttonDownSince) buttonDownSince = now;
    else if (now - buttonDownSince > 5000) factoryReset();
  } else {
    if (buttonDownSince && now - buttonDownSince > 200 &&
        now - buttonDownSince <= 5000 && !staUp &&
        !setupMode && !recoveryAp) {
      // Short press: reopen the setup/recovery AP on demand.
      startAp(configured());
      if (configured() && cfg.ssid.length()) beginSta();
    }
    buttonDownSince = 0;
  }

  // Mark the running image valid once the device has proven healthy
  // for a minute; a panic-looping OTA image rolls back instead
  // (CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE is on in the Arduino libs).
  if (!appMarkedValid && now - bootMs > 60000 &&
      (staUp || setupMode || recoveryAp) && ESP.getFreeHeap() > 30000) {
    appMarkedValid = true;
    esp_ota_mark_app_valid_cancel_rollback();
  }

  if (now - lastWifiCheck > 2000) {
    lastWifiCheck = now;
    bool valid = wifiValid();
    if (valid && !staUp) {
      onStaUp();
    } else if (valid && WiFi.localIP() != lastIp) {
      onStaUp();  // IP changed: refresh DNS pinning + mDNS
    } else if (!valid) {
      if (staUp) onStaDown();
      if (!wifiDownSince) wifiDownSince = now;
      // Setup/recovery AP closes after 30 min in every state (virgin,
      // configured-without-SSID, recovery) so the public-password AP
      // is never an open door forever. Configured boards reopen it in
      // a 10-min cycle while Wi-Fi is down; virgin boards reopen on
      // power-cycle or a short BOOT press.
      if ((setupMode || recoveryAp) && now - apOpenedMs > 30UL * 60000UL) {
        bool wasRecovery = recoveryAp;
        stopAp();
        apClosedMs = now;
        Serial.printf("%s AP fechado após 30 min.\n",
                      wasRecovery ? "Recovery" : "Setup");
      }
      if (configured() && !recoveryAp && apClosedMs &&
          now - apClosedMs > 10UL * 60000UL) {
        startAp(true);
        if (cfg.ssid.length()) beginSta();
      }
      if (configured() && cfg.ssid.length()) {
        if (!recoveryAp && !apClosedMs && now - wifiDownSince > 45000)
          startAp(true);
        // Retry STA at a calm cadence; reconnect() in a tight loop
        // hops channels and kicks portal clients.
        if (WiFi.status() == WL_DISCONNECTED ||
            WiFi.status() == WL_CONNECT_FAILED ||
            WiFi.status() == WL_NO_SSID_AVAIL) {
          if (now - lastStaAttemptMs > 20000) beginSta();
        }
      }
    }
  }
  if (now - lastStatsPersist > STATS_PERSIST_MS) persistStats();
  // Weekly blocklist auto-update, with failure backoff and a sane clock.
  if (staUp && cfg.blocklistUrl.length() && now - bootMs > 600000UL &&
      now - lastListCheck > 3600000UL &&
      (!lastListAttempt || now - lastListAttempt > 6UL * 3600000UL)) {
    lastListCheck = now;
    unsigned long updated = 0;
    if (prefs.begin("xoads", true)) {
      updated = prefs.getULong("blupdated", 0);
      prefs.end();
    }
    time_t t = time(nullptr);
    bool due = t > 1700000000 &&
               (updated == 0 ||
                updated > (unsigned long)t + 86400UL ||  // clock was wrong then
                (unsigned long)t - updated > 7UL * 86400UL);
    if (due) {
      lastListAttempt = now;
      String msg;
      downloadBlocklist(msg);
      Serial.println(msg);
    }
  }
  if (!dnsWork) delay(1);  // busy-poll only while packets are flowing
}
