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

static void loadConfig() {
  prefs.begin("xoads", true);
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
  prefs.end();
}
static void saveConfig() {
  prefs.begin("xoads", false);
  prefs.putString("ssid", cfg.ssid);       prefs.putString("wpass", cfg.wifiPass);
  prefs.putString("ahash", cfg.adminHash); prefs.putString("sip", cfg.staticIp);
  prefs.putString("gw", cfg.gateway);      prefs.putString("mask", cfg.netmask);
  prefs.putString("up1", cfg.upstream1);   prefs.putString("up2", cfg.upstream2);
  prefs.putBool("doh", cfg.useDoH);        prefs.putString("dohurl", cfg.dohUrl);
  prefs.putBool("prot", cfg.protection);   prefs.putUChar("bmode", cfg.blockMode);
  prefs.putBool("safes", cfg.safeSearch);  prefs.putBool("qlog", cfg.queryLog);
  prefs.putUChar("cats", cfg.cats);        prefs.putBool("rebind", cfg.rebind);
  prefs.putString("allow", cfg.allowList); prefs.putString("block", cfg.blockList);
  prefs.putString("local", cfg.localRecords);
  prefs.putString("blurl", cfg.blocklistUrl);
  prefs.end();
}

// ----------------------------------------------------------------- stats ---
struct Stats {
  uint64_t total = 0, blocked = 0, cached = 0, forwarded = 0, servfail = 0, dropped = 0;
};
static Stats stats;
static uint32_t bootMs = 0, lastStatsPersist = 0;

static void persistStats() {
  prefs.begin("xoads", false);
  prefs.putBytes("stats", &stats, sizeof(stats));
  prefs.end();
  lastStatsPersist = millis();
}
static void loadStats() {
  prefs.begin("xoads", true);
  if (prefs.getBytesLength("stats") == sizeof(stats))
    prefs.getBytes("stats", &stats, sizeof(stats));
  prefs.end();
}

struct LogEntry { char domain[128]; uint8_t clientLast; bool blocked; uint32_t atSec; };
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
  "settings.crashlytics.com", "e.crashlytics.com", "sentry.io",
  "hotjar.com", "fullstory.com", "mixpanel.com", "segment.io",
  "amplitude.com", "branch.io", "appsflyer.com", "adjust.com",
  "kochava.com", "onesignal.com", "pushwoosh.com", "clarity.ms",
  "bat.bing.com", "ads.microsoft.com", "adservice.microsoft.com",
  "telemetry.microsoft.com", "vortex.data.microsoft.com",
  "samsungads.com", "smetrics.samsung.com", "ads.samsung.com",
  "lgsmartad.com", "lgappstv.com", "robonet.lge.com",
  "miui.com", "xiaomi.com", "tracking.intl.miui.com",
  "ads.tiktok.com", "analytics.tiktok.com", "log.tiktokv.com",
  "ads.pinterest.com", "ct.pinterest.com", "ads.reddit.com",
  "events.reddit.com", "ads.snapchat.com", "tr.snapchat.com",
};

// ------------------------------------------------------------ list match ---
static bool listMatch(const String& list, const char* domain) {
  int start = 0;
  while (start < (int)list.length()) {
    int comma = list.indexOf(',', start);
    if (comma < 0) comma = list.length();
    String entry = list.substring(start, comma);
    entry.trim(); entry.toLowerCase();
    if (entry.length() && suffixMatch(domain, entry.c_str())) return true;
    start = comma + 1;
  }
  return false;
}
static bool domainBlockedNoAllow(const char* domain) {
  if (listMatch(cfg.blockList, domain)) return true;
  if (xoads::categoryMatch(domain, cfg.cats)) return true;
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
  uint64_t key = 0;
  uint32_t expiryMs = 0, storedMs = 0, lastUseMs = 0;
  uint16_t len = 0;
  uint8_t data[CACHE_MAX_PACKET];
};
static CacheEntry cache[CACHE_ENTRIES];

static uint64_t cacheKey(const char* qname, uint16_t qtype, uint16_t qclass) {
  uint64_t h = fnv1a64(qname);
  return h ^ (uint64_t(qtype) << 32) ^ qclass ^ 0x9E3779B97F4A7C15ULL;
}
// Walk answer/authority/additional RRs; optionally age TTLs, return min TTL.
static uint32_t walkRRs(uint8_t* pkt, size_t len, uint32_t ageSec, bool applyAge) {
  uint32_t minTtl = 0xFFFFFFFF;
  size_t pos = 12;
  uint16_t qd = get16(pkt + 4);
  for (int i = 0; i < qd; i++) {
    int n = skipName(pkt, len, pos);
    if (n < 0 || (size_t)n + 4 > len) return 0;
    pos = n + 4;
  }
  uint16_t total = get16(pkt + 6) + get16(pkt + 8) + get16(pkt + 10);
  for (int i = 0; i < total; i++) {
    int n = skipName(pkt, len, pos);
    if (n < 0 || (size_t)n + 10 > len) break;
    pos = n;
    uint16_t type = get16(pkt + pos);
    uint32_t ttl = get32(pkt + pos + 4);
    uint16_t rdlen = get16(pkt + pos + 8);
    if (type != 41) {  // not OPT
      if (ttl < minTtl) minTtl = ttl;
      if (applyAge) put32(pkt + pos + 4, ttl > ageSec ? ttl - ageSec : 0);
    }
    pos += 10 + rdlen;
    if (pos > len) break;
  }
  return minTtl == 0xFFFFFFFF ? 0 : minTtl;
}
static bool cacheGet(uint64_t key, uint16_t clientId, uint8_t* out, size_t& outLen) {
  uint32_t now = millis();
  for (auto& e : cache) {
    if (e.key != key || !e.len) continue;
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
static void cachePut(uint64_t key, const uint8_t* pkt, size_t len) {
  if (len > CACHE_MAX_PACKET || len < 12) return;
  uint8_t tmp[CACHE_MAX_PACKET];
  memcpy(tmp, pkt, len);
  uint32_t minTtl = walkRRs(tmp, len, 0, false);
  // Errors (SERVFAIL/REFUSED/...) and truncated answers are never cached;
  // NXDOMAIN/NODATA get a short negative TTL (see logic.h cacheTtlSeconds).
  uint32_t ttl = xoads::cacheTtlSeconds(get16(tmp + 2), get16(tmp + 6), minTtl);
  if (ttl == 0) return;
  CacheEntry* victim = &cache[0];
  for (auto& e : cache) {
    if (e.key == key || !e.len) { victim = &e; break; }
    if (e.lastUseMs < victim->lastUseMs) victim = &e;
  }
  victim->key = key;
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
static bool localRecordIp(const char* qname, IPAddress& ip) {
  int start = 0;
  while (start < (int)cfg.localRecords.length()) {
    int semi = cfg.localRecords.indexOf(';', start);
    if (semi < 0) semi = cfg.localRecords.length();
    String item = cfg.localRecords.substring(start, semi);
    int eq = item.indexOf('=');
    if (eq > 0) {
      String name = item.substring(0, eq); name.trim(); name.toLowerCase();
      String addr = item.substring(eq + 1); addr.trim();
      bool match = name.startsWith("*.")
          ? suffixMatch(qname, name.c_str() + 2) && strcmp(qname, name.c_str() + 2) != 0
          : name.equals(qname);
      if (match && ip.fromString(addr)) return true;
    }
    start = semi + 1;
  }
  return false;
}
// CNAME cloaking: tracker hides behind first-party CNAME. Inspect answers.
static bool answerCloaksTracker(uint8_t* pkt, size_t len) {
  size_t pos = 12;
  uint16_t qd = get16(pkt + 4), an = get16(pkt + 6);
  for (int i = 0; i < qd; i++) {
    int n = skipName(pkt, len, pos);
    if (n < 0 || (size_t)n + 4 > len) return false;
    pos = n + 4;
  }
  for (int i = 0; i < an; i++) {
    int n = skipName(pkt, len, pos);
    if (n < 0 || (size_t)n + 10 > len) return false;
    pos = n;
    uint16_t type = get16(pkt + pos), rdlen = get16(pkt + pos + 8);
    if (type == 5 && pos + 10 + rdlen <= len) {  // CNAME
      char target[256];
      if (parseName(pkt, len, pos + 10, target, sizeof(target)) > 0 &&
          !listMatch(cfg.allowList, target) && domainBlockedNoAllow(target))
        return true;
    }
    pos += 10 + rdlen;
    if (pos > len) return false;
  }
  return false;
}

// Full answer inspection: CNAME cloaking + anti-rebinding. Local records
// and allowlisted names may legitimately resolve to private addresses.
static bool answerIsBad(uint8_t* pkt, size_t len, const char* qname) {
  if (!protectionActive()) return false;
  if (answerCloaksTracker(pkt, len)) return true;
  if (cfg.rebind && !listMatch(cfg.allowList, qname)) {
    IPAddress localIp;
    if (!localRecordIp(qname, localIp) && xoads::answerHasPrivateAddress(pkt, len))
      return true;
  }
  return false;
}

// ------------------------------------------------------------- DNS proxy ---
static WiFiUDP dnsUdp, upstreamUdp;
static WiFiServer dnsTcp(53);

struct Pending {
  bool active = false;
  IPAddress client; uint16_t clientPort = 0, clientId = 0, upstreamId = 0;
  uint32_t sentMs = 0; uint8_t tries = 0;
  uint16_t qlen = 0; uint8_t query[PENDING_MAX_PACKET];
  char qname[256]; uint16_t qtype = 0, qclass = 1;
};
static Pending pending[PENDING_SLOTS];

static bool isLanIp(IPAddress ip) {
  return ip[0] == 10 || ip[0] == 127 || (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) ||
         (ip[0] == 192 && ip[1] == 168) || (ip[0] == 169 && ip[1] == 254);
}
// Per-client rate limit (open-resolver / amplification hygiene).
struct RateSlot { uint32_t ip = 0, windowMs = 0; uint16_t count = 0; };
static RateSlot rateSlots[32];
static bool rateOk(IPAddress ip) {
  uint32_t key = (uint32_t)ip, now = millis();
  RateSlot* slot = nullptr;
  for (auto& s : rateSlots) if (s.ip == key) { slot = &s; break; }
  if (!slot) {
    slot = &rateSlots[0];
    for (auto& s : rateSlots) if (now - s.windowMs > 1000) { slot = &s; break; }
    slot->ip = key; slot->windowMs = now; slot->count = 0;
  }
  if (now - slot->windowMs >= 1000) { slot->windowMs = now; slot->count = 0; }
  return ++slot->count <= RATE_LIMIT_QPS;
}

static void sendUdp(IPAddress ip, uint16_t port, const uint8_t* pkt, size_t len) {
  dnsUdp.beginPacket(ip, port);
  dnsUdp.write(pkt, len);
  dnsUdp.endPacket();
}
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

// DoH upstream (optional, synchronous): RFC 8484 POST. Blocks the loop for
// the TLS round-trip, so UDP remains the default for latency; enable DoH
// only if upstream privacy matters more than response time.
static void applyRootCAs(WiFiClientSecure& client) {
  // Validated TLS against pinned roots (see certs.h). Unknown CAs fail
  // closed; there is deliberately no setInsecure() fallback.
  client.setCACert(kRootCAs);
}
static size_t forwardDoH(const uint8_t* q, size_t qlen, uint8_t* out, size_t outSize) {
  WiFiClientSecure client;
  applyRootCAs(client);
  client.setTimeout(3);
  HTTPClient http;
  if (!http.begin(client, cfg.dohUrl)) return 0;
  http.addHeader("Content-Type", "application/dns-message");
  http.addHeader("Accept", "application/dns-message");
  http.setTimeout(3000);
  int code = http.POST((uint8_t*)q, qlen);
  size_t n = 0;
  if (code == 200) {
    int len = http.getSize();
    if (len > (int)outSize) n = outSize + 1;  // oversized sentinel
    else if (len > 0)
      n = http.getStreamPtr()->readBytes(out, len);
  }
  http.end();
  return n;
}

// Returns response length if answered locally, 0 if forwarded async,
// -1 if dropped. `tcp` forces synchronous handling.
static int handleQuery(uint8_t* q, size_t qlen, IPAddress client, uint16_t clientPort,
                       uint8_t* out, size_t outSize, bool tcp) {
  if (qlen < 12 || (get16(q + 2) & 0x8000) || get16(q + 4) != 1) return -1;
  char qname[256];
  int qend = parseName(q, qlen, 12, qname, sizeof(qname));
  if (qend < 0 || (size_t)qend + 4 > qlen) return -1;
  uint16_t qtype = get16(q + qend), qclass = get16(q + qend + 2);
  uint16_t clientId = get16(q);
  stats.total++;

  IPAddress localIp;
  if (qtype == 1 && localRecordIp(qname, localIp)) {
    uint8_t rdata[4] = {localIp[0], localIp[1], localIp[2], localIp[3]};
    logQuery(qname, client, false);
    return buildResponse(q, qlen, out, outSize, 0, rdata, 4, 1, 60);
  }
  if (protectionActive() && isBlocked(qname)) {
    stats.blocked++;
    logQuery(qname, client, true);
    return blockedResponse(q, qlen, qtype, out, outSize);
  }
  // Pause means pause: blocking, categories, SafeSearch and rebinding
  // protection all stop together (documented in the READMEs).
  if (protectionActive() && safeSearchActive() && (qtype == 1 || qtype == 28)) {
    if (const char* target = xoads::safeSearchTarget(qname)) {
      uint8_t rdata[128];
      size_t rl = encodeName(target, rdata, sizeof(rdata));
      if (rl) return buildResponse(q, qlen, out, outSize, 0, rdata, rl, 5, 300);
    }
  }
  uint64_t key = cacheKey(qname, qtype, qclass);
  size_t cachedLen = 0;
  if (cacheGet(key, clientId, out, cachedLen)) {
    if (answerIsBad(out, cachedLen, qname)) {
      stats.blocked++;
      return blockedResponse(q, qlen, qtype, out, outSize);
    }
    stats.cached++;
    logQuery(qname, client, false);
    return (int)cachedLen;
  }
  logQuery(qname, client, false);
  stats.forwarded++;

  if (cfg.useDoH) {
    size_t n = forwardDoH(q, qlen, out, outSize);
    if (n > outSize)  // answer too big for the buffer/transport
      return tcp ? buildResponse(q, qlen, out, outSize, 2, nullptr, 0, 0, 0)
                 : truncatedResponse(q, qlen, out, outSize);
    if (n >= 12 && !xoads::responseMatchesQuery(out, n, clientId, qname, qtype, qclass))
      n = 0;  // answer does not belong to this question: discard
    if (n >= 12) {
      if (!tcp && n > xoads::clientUdpLimit(q, qlen))
        return truncatedResponse(q, qlen, out, outSize);
      if (answerIsBad(out, n, qname)) {
        stats.blocked++;
        return blockedResponse(q, qlen, qtype, out, outSize);
      }
      put16(out, clientId);
      cachePut(key, out, n);
      return (int)n;
    }
    stats.servfail++;
    return buildResponse(q, qlen, out, outSize, 2, nullptr, 0, 0, 0);
  }
  if (tcp) {  // synchronous TCP-to-TCP forwarding to primary upstream
    IPAddress up;
    if (!up.fromString(cfg.upstream1)) return buildResponse(q, qlen, out, outSize, 2, nullptr, 0, 0, 0);
    WiFiClient c;
    c.setTimeout(2);
    if (!c.connect(up, 53)) { stats.servfail++; return buildResponse(q, qlen, out, outSize, 2, nullptr, 0, 0, 0); }
    uint8_t lenBuf[2] = {(uint8_t)(qlen >> 8), (uint8_t)qlen};
    c.write(lenBuf, 2); c.write(q, qlen);
    uint32_t deadline = millis() + 2000;
    while (c.available() < 2 && (int32_t)(millis() - deadline) < 0) delay(2);
    if (c.available() < 2) { c.stop(); stats.servfail++; return buildResponse(q, qlen, out, outSize, 2, nullptr, 0, 0, 0); }
    size_t rlen = (c.read() << 8) | c.read();
    if (rlen > outSize) { c.stop(); stats.servfail++; return buildResponse(q, qlen, out, outSize, 2, nullptr, 0, 0, 0); }
    size_t got = c.readBytes(out, rlen);
    c.stop();
    if (got == rlen && got >= 12 &&
        xoads::responseMatchesQuery(out, got, clientId, qname, qtype, qclass)) {
      if (answerIsBad(out, got, qname)) {
        stats.blocked++;
        return blockedResponse(q, qlen, qtype, out, outSize);
      }
      cachePut(key, out, got);
      return (int)got;
    }
    stats.servfail++;
    return buildResponse(q, qlen, out, outSize, 2, nullptr, 0, 0, 0);
  }
  if (qlen > PENDING_MAX_PACKET) { stats.servfail++; return buildResponse(q, qlen, out, outSize, 2, nullptr, 0, 0, 0); }
  for (auto& p : pending) {
    if (p.active) continue;
    p.active = true;
    p.client = client; p.clientPort = clientPort; p.clientId = clientId;
    p.upstreamId = (uint16_t)esp_random();
    p.sentMs = millis(); p.tries = 1;
    p.qlen = qlen;
    memcpy(p.query, q, p.qlen);
    strncpy(p.qname, qname, sizeof(p.qname) - 1); p.qname[sizeof(p.qname) - 1] = 0;
    p.qtype = qtype; p.qclass = qclass;
    if (!forwardUdp(p, cfg.upstream1)) forwardUdp(p, cfg.upstream2);
    return 0;
  }
  stats.dropped++;  // all slots busy: client will retry; better than queueing stale
  return -1;
}

static void pollUpstream() {
  int len = upstreamUdp.parsePacket();
  if (len < 12) return;
  IPAddress src = upstreamUdp.remoteIP();
  IPAddress up1, up2;
  up1.fromString(cfg.upstream1); up2.fromString(cfg.upstream2);
  if (src != up1 && src != up2) { upstreamUdp.clear(); return; }  // spoofing guard
  static uint8_t buf[MAX_PACKET];
  bool oversized = len > (int)sizeof(buf);
  len = upstreamUdp.read(buf, min(len, (int)sizeof(buf)));
  if (len < 12) return;
  uint16_t id = get16(buf);
  for (auto& p : pending) {
    if (!p.active || p.upstreamId != id) continue;
    // Bind the answer to the question: a spoofed packet that only guesses
    // the ID must not resolve (or kill) someone else's query.
    if (!xoads::responseMatchesQuery(buf, len, id, p.qname, p.qtype, p.qclass))
      continue;
    p.active = false;
    if (oversized || (size_t)len > xoads::clientUdpLimit(p.query, p.qlen)) {
      uint8_t out[600];
      size_t n = truncatedResponse(p.query, p.qlen, out, sizeof(out));
      if (n) sendUdp(p.client, p.clientPort, out, n);
      return;
    }
    if (answerIsBad(buf, len, p.qname)) {
      stats.blocked++;
      uint8_t out[600];
      size_t n = blockedResponse(p.query, p.qlen, p.qtype, out, sizeof(out));
      if (n) sendUdp(p.client, p.clientPort, out, n);
      return;
    }
    cachePut(cacheKey(p.qname, p.qtype, p.qclass), buf, len);
    put16(buf, p.clientId);
    sendUdp(p.client, p.clientPort, buf, len);
    return;
  }
}
static void pollPendingTimeouts() {
  uint32_t now = millis();
  for (auto& p : pending) {
    if (!p.active) continue;
    uint32_t age = now - p.sentMs;
    if (p.tries == 1 && age >= UPSTREAM_RETRY_MS) {
      p.tries = 2;
      forwardUdp(p, cfg.upstream2);
    } else if (age >= UPSTREAM_DEADLINE_MS) {
      p.active = false;
      stats.servfail++;
      uint8_t out[600];
      size_t n = buildResponse(p.query, p.qlen, out, sizeof(out), 2, nullptr, 0, 0, 0);
      if (n) sendUdp(p.client, p.clientPort, out, n);
    }
  }
}
static void pollDnsUdp() {
  int len = dnsUdp.parsePacket();
  if (len < 12) return;
  IPAddress client = dnsUdp.remoteIP();
  uint16_t port = dnsUdp.remotePort();
  static uint8_t q[MAX_PACKET], out[MAX_PACKET];
  if (len > (int)sizeof(q)) { dnsUdp.clear(); stats.dropped++; return; }
  len = dnsUdp.read(q, len);
  if (len < 12) return;
  if (!isLanIp(client) || !rateOk(client)) { stats.dropped++; return; }
  int n = handleQuery(q, len, client, port, out, sizeof(out), false);
  if (n > 0) sendUdp(client, port, out, n);
}
static void pollDnsTcp() {
  WiFiClient c = dnsTcp.accept();
  if (!c) return;
  c.setTimeout(1);
  uint32_t deadline = millis() + 1000;
  while (c.connected() && c.available() < 2 && (int32_t)(millis() - deadline) < 0) delay(2);
  if (c.available() >= 2 && isLanIp(c.remoteIP())) {
    size_t qlen = (c.read() << 8) | c.read();
    static uint8_t q[MAX_PACKET];
    static uint8_t* out = nullptr;  // heap: 4 KB in BSS overflowed classic DRAM
    if (!out) out = (uint8_t*)malloc(4096);
    if (!out) { c.stop(); return; }
    if (qlen >= 12 && qlen <= sizeof(q) && c.readBytes(q, qlen) == qlen) {
      int n = handleQuery(q, qlen, c.remoteIP(), c.remotePort(), out, 4096, true);
      if (n > 0) {
        uint8_t lb[2] = {(uint8_t)(n >> 8), (uint8_t)n};
        c.write(lb, 2); c.write(out, n);
      }
    }
  }
  c.stop();
}

// ---------------------------------------------------------------- web UI ---
#include "webui.h"
static WebServer server(80);
static DNSServer captiveDns;
static String sessionToken;
static File listUploadFile;
static bool listUploadOk = false;
static bool listUploadTooBig = false;
static size_t listUploadBytes = 0;
static uint32_t loginWindowMs = 0;
static uint8_t loginFails = 0;

static String sha256Hex(const String& s) {
  uint8_t digest[32];
  dnsutil::sha256((const uint8_t*)s.c_str(), s.length(), digest);
  String out;
  for (int i = 0; i < 32; i++) { char b[3]; snprintf(b, 3, "%02x", digest[i]); out += b; }
  return out;
}
static String salt() {
  prefs.begin("xoads", false);
  String s = prefs.getString("salt", "");
  if (s.length() < 8) {
    s = String(esp_random(), HEX) + String(esp_random(), HEX);
    prefs.putString("salt", s);
  }
  prefs.end();
  return s;
}
static bool configured() { return cfg.adminHash.length() > 0; }
static bool checkPassword(const String& pw) {
  if (!cfg.adminHash.length()) return setupMode;  // virgin board only
  String h = sha256Hex(salt() + ":" + pw);
  if (h.length() != cfg.adminHash.length()) return false;
  uint8_t diff = 0;  // constant-time compare
  for (size_t i = 0; i < h.length(); i++) diff |= h[i] ^ cfg.adminHash[i];
  return diff == 0;
}
static bool authed() {
  // Setup/recovery AP on an already-configured board must NOT unlock the
  // API: the AP password is public. Only a virgin board (no admin hash
  // yet) is open, and only until first setup creates the password.
  if (setupMode && !configured()) return true;
  String cookie = server.header("Cookie");
  return sessionToken.length() && cookie.indexOf("session=" + sessionToken) >= 0;
}
static bool requireAuth() {
  if (authed()) return true;
  server.send(401, "application/json", "{\"error\":\"unauthorized\"}");
  return false;
}
static bool requireCsrf() {  // custom header => cross-site forms can't forge it
  if (server.header("X-Requested-With") == "fetch") return true;
  server.send(403, "application/json", "{\"error\":\"csrf\"}");
  return false;
}
// Minimal JSON field extraction for our own flat payloads.
static String jsonStr(const String& body, const char* key) {
  String pat = String("\"") + key + "\":\"";
  int i = body.indexOf(pat);
  if (i < 0) return "";
  i += pat.length();
  String out;
  for (; i < (int)body.length(); i++) {
    char c = body[i];
    if (c == '\\' && i + 1 < (int)body.length()) {
      char n = body[++i];
      out += (n == 'n' ? '\n' : n == 't' ? '\t' : n);
    } else if (c == '"') break;
    else out += c;
  }
  return out;
}
static long jsonNum(const String& body, const char* key, long dflt) {
  String pat = String("\"") + key + "\":";
  int i = body.indexOf(pat);
  return i < 0 ? dflt : body.substring(i + pat.length()).toInt();
}
static bool jsonBool(const String& body, const char* key, bool dflt) {
  String pat = String("\"") + key + "\":";
  int i = body.indexOf(pat);
  if (i < 0) return dflt;
  return body.substring(i + pat.length()).startsWith("true");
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
static void sendJson(const String& body) { server.send(200, "application/json", body); }

// ------------------------------------------------------- blocklist fetch ---
static bool downloadBlocklist(String& message) {
  if (!cfg.blocklistUrl.length()) { message = "URL da blocklist não configurada."; return false; }
  HTTPClient http;
  WiFiClientSecure secure;
  WiFiClient plain;
  bool https = cfg.blocklistUrl.startsWith("https://");
  if (https) applyRootCAs(secure);  // validated TLS; CRC + sorted check on top
  bool ok = https ? http.begin(secure, cfg.blocklistUrl) : http.begin(plain, cfg.blocklistUrl);
  if (!ok) { message = "URL inválida."; return false; }
  http.setTimeout(15000);
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
  int code = http.GET();
  if (code != 200) { message = "HTTP " + String(code); http.end(); return false; }
  int total = http.getSize();
  if (total <= 16 || total > (int)(16 + BLOCKLIST_MAX_DOMAINS * 8)) {
    message = "Tamanho inesperado."; http.end(); return false;
  }
  LittleFS.remove(gBlocklist.inactivePath());
  File f = LittleFS.open(gBlocklist.inactivePath(), "w");
  if (!f) { message = "Sem espaço na flash."; http.end(); return false; }
  WiFiClient* stream = http.getStreamPtr();
  uint8_t buf[1024];
  int remaining = total;
  uint32_t deadline = millis() + 60000;
  while (remaining > 0 && (int32_t)(millis() - deadline) < 0) {
    esp_task_wdt_reset();
    int avail = stream->available();
    if (!avail) { delay(5); continue; }
    int n = stream->readBytes(buf, min(avail, min((int)sizeof(buf), remaining)));
    if (n <= 0) break;
    f.write(buf, n);
    remaining -= n;
  }
  f.close();
  http.end();
  if (remaining != 0) { LittleFS.remove(gBlocklist.inactivePath()); message = "Download incompleto."; return false; }
  if (!gBlocklist.activateFile(gBlocklist.inactivePath())) {
    message = "Arquivo inválido (CRC/formato); lista anterior mantida.";
    return false;
  }
  message = "Blocklist atualizada: " + String(gBlocklist.count()) + " domínios.";
  return true;
}

static void factoryReset() {
  prefs.begin("xoads", false);
  prefs.clear();
  prefs.end();
  LittleFS.remove("/block_a.bin");
  LittleFS.remove("/block_b.bin");
  LittleFS.remove("/block_tmp.bin");
  delay(300);
  ESP.restart();
}

static bool hasKey(const String& body, const char* key) {
  return body.indexOf(String("\"") + key + "\":") >= 0;
}
static long upstreamLatencyMs = -1;
static String updateVersion, updateUrl;
static uint32_t lastUpdateCheckMs = 0;
static void checkForUpdate() {
  // At most every 6 h, only when the panel asks for status. Any failure
  // is silent; this never downloads or installs anything by itself.
  uint32_t now = millis();
  if (lastUpdateCheckMs && now - lastUpdateCheckMs < 6UL * 3600000UL) return;
  lastUpdateCheckMs = now;
  WiFiClientSecure client;
  applyRootCAs(client);
  client.setTimeout(4);
  HTTPClient http;
  if (!http.begin(client, "https://api.github.com/repos/ItsNotNILO/XoAds/releases/latest"))
    return;
  http.addHeader("User-Agent", "XoAds/" FW_VERSION);
  http.setTimeout(4000);
  if (http.GET() == 200) {
    String body = http.getString();
    String tag = jsonStr(body, "tag_name");
    if (tag.length() && xoads::compareVersion(tag.c_str(), FW_VERSION) > 0) {
      updateVersion = tag.startsWith("v") ? tag.substring(1) : tag;
      updateUrl = jsonStr(body, "html_url");
    } else {
      updateVersion = "";
      updateUrl = "";
    }
  }
  http.end();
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
  while (millis() - t0 < 2000) {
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
      char norm[256];
      if (!dnsutil::normalizeDomain(item.substring(0, eq).c_str(), norm, sizeof(norm)))
        return false;
      if (!xoads::validIPv4(item.substring(eq + 1).c_str())) return false;
    }
    start = semi + 1;
  }
  return true;
}

static void setupWeb() {
  const char* hdrs[] = {"Cookie", "X-Requested-With"};
  server.collectHeaders(hdrs, 2);
  server.on("/", HTTP_GET, []() {
    if (setupMode || (recoveryAp && !authed())) {
      // First setup (virgin board) or Wi-Fi recovery. On a configured
      // board the form demands the current admin password (see /setup);
      // the panel/API stay locked until login.
      String html = FPSTR(kSetupHtml);
      String nets;
      int n = WiFi.scanNetworks();
      for (int i = 0; i < n && i < 20; i++) {
        String ssid = htmlEsc(WiFi.SSID(i));  // neighbor SSIDs are untrusted
        nets += "<option value=\"" + ssid + "\">" + ssid + "</option>";
      }
      html.replace("%NETS%", nets);
      server.send(200, "text/html", html);
    } else {
      server.send_P(200, "text/html", kIndexHtml);
    }
  });
  server.on("/setup", HTTP_POST, []() {
    if (!setupMode && !recoveryAp) { server.send(403, "text/plain", "já configurado"); return; }
    String ssid = server.arg("ssid");
    String newPass = server.arg("apass");
    String sip = server.arg("sip"), gw = server.arg("gw");
    auto bad = [](const char* msg) {
      server.send(400, "text/html", String("<meta charset=utf-8><p>") + msg + "</p>");
    };
    if (!ssid.length()) { bad("Informe o nome da rede / Enter the network name."); return; }
    if ((sip.length() && !xoads::validIPv4(sip.c_str())) ||
        (gw.length() && !xoads::validIPv4(gw.c_str()))) {
      bad("IP fixo/gateway inválido / Invalid static IP/gateway."); return;
    }
    if (configured()) {
      // Recovery on a configured board: current admin password required,
      // rate-limited like login. The public AP password alone unlocks
      // nothing. New admin password is optional here (blank = keep).
      uint32_t now = millis();
      if (now - loginWindowMs > 60000) { loginWindowMs = now; loginFails = 0; }
      if (loginFails >= 5) { server.send(429, "text/plain", "rate"); return; }
      if (!checkPassword(server.arg("curpass"))) {
        loginFails++;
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
    cfg.ssid = ssid;
    cfg.wifiPass = server.arg("wpass");
    if (newPass.length()) cfg.adminHash = sha256Hex(salt() + ":" + newPass);
    cfg.staticIp = sip;
    cfg.gateway = gw;
    saveConfig();
    server.send(200, "text/html",
                "<meta charset=utf-8><p>Salvo. Reiniciando… aponte o DNS do roteador "
                "para o IP deste aparelho e acesse http://xoads.local</p>");
    delay(800);
    ESP.restart();
  });
  // Captive-portal probes (Android/Windows/iOS).
  for (const char* p : {"/generate_204", "/hotspot-detect.html", "/ncsi.txt", "/connecttest.txt"})
    server.on(p, HTTP_GET, []() {
      if (!setupMode && !recoveryAp) { server.send(404, "text/plain", "not found"); return; }
      server.sendHeader("Location", "http://192.168.4.1/");
      server.send(302, "text/plain", "");
    });
  server.on("/healthz", HTTP_GET, []() {
    server.send(200, "text/plain",
                "ok uptime=" + String((millis() - bootMs) / 1000) +
                " blocked=" + String((unsigned long)stats.blocked) + "\n");
  });
  server.on("/api/login", HTTP_POST, []() {
    if (!requireCsrf()) return;
    uint32_t now = millis();
    if (now - loginWindowMs > 60000) { loginWindowMs = now; loginFails = 0; }
    if (loginFails >= 5) { server.send(429, "application/json", "{\"error\":\"rate\"}"); return; }
    if (!checkPassword(jsonStr(server.arg("plain"), "password"))) {
      loginFails++;
      server.send(401, "application/json", "{\"error\":\"bad password\"}");
      return;
    }
    sessionToken = sha256Hex(String(esp_random()) + String(millis())).substring(0, 32);
    server.sendHeader("Set-Cookie", "session=" + sessionToken + "; Path=/; HttpOnly; SameSite=Strict");
    sendJson("{\"ok\":true}");
  });
  server.on("/api/status", HTTP_GET, []() {
    if (!requireAuth()) return;
    if (!setupMode) checkForUpdate();
    String j = "{\"version\":\"" FW_VERSION "\"";
    j += ",\"protection\":" + String(protectionActive() ? "true" : "false");
    j += ",\"total\":" + String((unsigned long)stats.total);
    j += ",\"blocked\":" + String((unsigned long)stats.blocked);
    j += ",\"cached\":" + String((unsigned long)stats.cached);
    j += ",\"servfail\":" + String((unsigned long)stats.servfail);
    j += ",\"listCount\":" + String(gBlocklist.count());
    j += ",\"uptimeSec\":" + String((millis() - bootMs) / 1000);
    j += ",\"freeHeap\":" + String(ESP.getFreeHeap());
    j += ",\"ip\":\"" + WiFi.localIP().toString() + "\"";
    j += ",\"up1\":\"" + jsonEsc(cfg.upstream1) + "\",\"up2\":\"" + jsonEsc(cfg.upstream2) + "\"";
    j += ",\"doh\":" + String(cfg.useDoH ? "true" : "false");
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
    prefs.begin("xoads", true);
    j += ",\"listUpdated\":" + String(prefs.getULong("blupdated", 0));
    prefs.end();
    j += ",\"updateVersion\":\"" + jsonEsc(updateVersion) + "\"";
    j += ",\"updateUrl\":\"" + jsonEsc(updateUrl) + "\"";
    j += ",\"log\":[";
    bool first = true;
    for (int i = 0; i < 32; i++) {
      const LogEntry& e = queryLogRing[(logHead + 31 - i) % 32];
      if (!e.domain[0]) continue;
      if (!first) j += ",";
      first = false;
      j += "{\"d\":\"" + jsonEsc(e.domain) + "\",\"b\":" + String(e.blocked ? "true" : "false") +
           ",\"c\":" + String(e.clientLast) + "}";
      if (j.length() > 6000) break;
    }
    j += "]}";
    sendJson(j);
  });
  server.on("/api/config", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    String b = server.arg("plain");
    // Same validation as backup import, all-or-nothing: a bad field
    // rejects the whole save instead of half-applying it.
    String up1 = hasKey(b, "up1") ? jsonStr(b, "up1") : cfg.upstream1;
    String up2 = hasKey(b, "up2") ? jsonStr(b, "up2") : cfg.upstream2;
    String dohurl = hasKey(b, "dohurl") ? jsonStr(b, "dohurl") : cfg.dohUrl;
    String blurl = hasKey(b, "blurl") ? jsonStr(b, "blurl") : cfg.blocklistUrl;
    String allowRaw = hasKey(b, "allow") ? jsonStr(b, "allow") : cfg.allowList;
    String blockRaw = hasKey(b, "block") ? jsonStr(b, "block") : cfg.blockList;
    String local = hasKey(b, "local") ? jsonStr(b, "local") : cfg.localRecords;
    long bmode = jsonNum(b, "bmode", cfg.blockMode);
    long cats = jsonNum(b, "cats", cfg.cats);
    char allowNorm[1024], blockNorm[1024];
    if (!xoads::validIPv4(up1.c_str()) || !xoads::validIPv4(up2.c_str()) ||
        (dohurl.length() && !xoads::validHttpsUrl(dohurl.c_str())) ||
        (blurl.length() && !xoads::validHttpsUrl(blurl.c_str())) ||
        !xoads::normalizeDomainList(allowRaw.c_str(), allowNorm, sizeof(allowNorm)) ||
        !xoads::normalizeDomainList(blockRaw.c_str(), blockNorm, sizeof(blockNorm)) ||
        !validLocalRecords(local) || bmode < 0 || bmode > 1 ||
        cats < 0 || cats > 0x3F) {
      sendJson("{\"ok\":false,\"message\":\"Configuração inválida — confira IPs, URLs e listas (domínios separados por vírgula). / Invalid settings — check IPs, URLs and lists (comma-separated domains).\"}");
      return;
    }
    cfg.upstream1 = up1; cfg.upstream2 = up2;
    cfg.useDoH = jsonBool(b, "doh", cfg.useDoH);
    cfg.dohUrl = dohurl;
    cfg.blockMode = (uint8_t)bmode;
    cfg.safeSearch = jsonBool(b, "safes", cfg.safeSearch);
    cfg.rebind = jsonBool(b, "rebind", cfg.rebind);
    cfg.queryLog = jsonBool(b, "qlog", cfg.queryLog);
    cfg.cats = (uint8_t)cats;
    cfg.allowList = allowNorm; cfg.blockList = blockNorm;
    cfg.localRecords = local; cfg.blocklistUrl = blurl;
    saveConfig();
    sendJson("{\"ok\":true,\"message\":\"Configuração salva.\"}");
  });
  server.on("/api/pause", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    long minutes = jsonNum(server.arg("plain"), "minutes", 5);
    if (minutes < 1 || minutes > 1440) minutes = 5;
    cfg.pauseUntilMs = millis() + minutes * 60000UL;
    sendJson("{\"ok\":true,\"message\":\"Pausado por " + String(minutes) + " min.\"}");
  });
  server.on("/api/resume", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    cfg.pauseUntilMs = 0; cfg.protection = true; saveConfig();
    sendJson("{\"ok\":true,\"message\":\"Proteção ativa.\"}");
  });
  server.on("/api/update-list", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    String msg;
    bool ok = downloadBlocklist(msg);
    sendJson(String("{\"ok\":") + (ok ? "true" : "false") + ",\"message\":\"" + jsonEsc(msg) + "\"}");
  });
  // Direct blocklist upload from the owner's PC — the no-hosting path:
  // pick blocklist.bin in the panel and it is validated (magic/CRC/sorted)
  // and activated A/B exactly like a downloaded list.
  server.on("/api/upload-list", HTTP_POST,
    []() {
      if (!authed()) { server.send(401, "application/json", "{\"error\":\"unauthorized\"}"); return; }
      if (listUploadTooBig) {
        LittleFS.remove(gBlocklist.inactivePath());
        sendJson("{\"ok\":false,\"message\":\"Arquivo grande demais; lista anterior mantida.\"}");
        return;
      }
      if (!listUploadOk || !gBlocklist.activateFile(gBlocklist.inactivePath())) {
        LittleFS.remove(gBlocklist.inactivePath());
        sendJson("{\"ok\":false,\"message\":\"Arquivo inválido (CRC/formato); lista anterior mantida.\"}");
        return;
      }
      sendJson(String("{\"ok\":true,\"message\":\"Blocklist instalada: ") +
               String(gBlocklist.count()) + " domínios.\"}");
    },
    []() {
      if (!authed() || server.header("X-Requested-With") != "fetch") return;
      HTTPUpload& up = server.upload();
      if (up.status == UPLOAD_FILE_START) {
        esp_task_wdt_reset();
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
      }
    });
  server.on("/api/allow-domain", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    char norm[256];
    String d = jsonStr(server.arg("plain"), "domain");
    if (!dnsutil::normalizeDomain(d.c_str(), norm, sizeof(norm))) {
      sendJson("{\"ok\":false,\"message\":\"Domínio inválido / Invalid domain.\"}");
      return;
    }
    if (!listMatch(cfg.allowList, norm)) {
      if (cfg.allowList.length()) cfg.allowList += ",";
      cfg.allowList += norm;
      saveConfig();
    }
    sendJson(String("{\"ok\":true,\"message\":\"") + norm +
             " liberado / allowed.\"}");
  });
  server.on("/api/selftest", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    bool en = jsonStr(server.arg("plain"), "lang") == "en";
    long lat = measureUpstreamLatency();
    String j = "{\"ok\":true,\"lines\":[";
    auto line = [&](const String& txt, bool first) {
      if (!first) j += ",";
      j += "\"" + jsonEsc(txt) + "\"";
    };
    line(String(WiFi.status() == WL_CONNECTED ? "✅ " : "❌ ") +
         (en ? "Wi-Fi " : "Wi-Fi ") + WiFi.SSID() + " (" + String(WiFi.RSSI()) + " dBm)", true);
    line(String(lat >= 0 ? "✅ " : "❌ ") +
         (en ? "Upstream " : "Upstream ") + cfg.upstream1 +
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
  server.on("/api/restore", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    String b = server.arg("plain");
    auto fail = []() {
      sendJson("{\"ok\":false,\"message\":\"Backup inválido / Invalid backup.\"}");
    };
    if (jsonStr(b, "app") != "xoads") { fail(); return; }
    String up1 = jsonStr(b, "up1"), up2 = jsonStr(b, "up2");
    String dohurl = jsonStr(b, "dohurl"), blurl = jsonStr(b, "blurl");
    String allow = jsonStr(b, "allow"), block = jsonStr(b, "block");
    String local = jsonStr(b, "local");
    String sip = jsonStr(b, "staticIp"), gw = jsonStr(b, "gateway");
    String mask = jsonStr(b, "netmask");
    long bmode = jsonNum(b, "bmode", 0), cats = jsonNum(b, "cats", 0);
    char allowNorm[1024], blockNorm[1024];
    if (!xoads::validIPv4(up1.c_str()) || !xoads::validIPv4(up2.c_str()) ||
        (dohurl.length() && !xoads::validHttpsUrl(dohurl.c_str())) ||
        (blurl.length() && !xoads::validHttpsUrl(blurl.c_str())) ||
        !xoads::normalizeDomainList(allow.c_str(), allowNorm, sizeof(allowNorm)) ||
        !xoads::normalizeDomainList(block.c_str(), blockNorm, sizeof(blockNorm)) ||
        !validLocalRecords(local) ||
        (sip.length() && !xoads::validIPv4(sip.c_str())) ||
        (gw.length() && !xoads::validIPv4(gw.c_str())) ||
        (mask.length() && !xoads::validIPv4(mask.c_str())) ||
        bmode < 0 || bmode > 1 || cats < 0 || cats > 0x3F) { fail(); return; }
    cfg.upstream1 = up1; cfg.upstream2 = up2;
    cfg.useDoH = jsonBool(b, "doh", false); cfg.dohUrl = dohurl;
    cfg.blockMode = (uint8_t)bmode;
    cfg.safeSearch = jsonBool(b, "safes", false);
    cfg.rebind = jsonBool(b, "rebind", true);
    cfg.queryLog = jsonBool(b, "qlog", false);
    cfg.cats = (uint8_t)cats;
    cfg.allowList = allowNorm; cfg.blockList = blockNorm;
    cfg.localRecords = local; cfg.blocklistUrl = blurl;
    cfg.staticIp = sip; cfg.gateway = gw;
    if (mask.length()) cfg.netmask = mask;
    saveConfig();
    sendJson("{\"ok\":true,\"message\":\"Backup restaurado / Backup restored.\"}");
  });
  server.on("/api/reboot", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    sendJson("{\"ok\":true,\"message\":\"Reiniciando…\"}");
    persistStats(); delay(300); ESP.restart();
  });
  server.on("/api/factory-reset", HTTP_POST, []() {
    if (!requireAuth() || !requireCsrf()) return;
    sendJson("{\"ok\":true,\"message\":\"Resetando…\"}");
    delay(300); factoryReset();
  });
  server.on("/api/ota", HTTP_POST,
    []() {
      if (!authed()) { server.send(401, "text/plain", "unauthorized"); return; }
      bool ok = !Update.hasError();
      server.send(ok ? 200 : 500, "text/plain", ok ? "OK" : "FAIL");
      if (ok) { persistStats(); delay(300); ESP.restart(); }
    },
    []() {
      if (!authed()) return;
      HTTPUpload& up = server.upload();
      if (up.status == UPLOAD_FILE_START) {
        esp_task_wdt_reset();
        Update.begin(UPDATE_SIZE_UNKNOWN);
      } else if (up.status == UPLOAD_FILE_WRITE) {
        esp_task_wdt_reset();
        Update.write(up.buf, up.currentSize);
      } else if (up.status == UPLOAD_FILE_END) {
        Update.end(true);
      } else if (up.status == UPLOAD_FILE_ABORTED) {
        Update.abort();
      }
    });
  server.on("/metrics", HTTP_GET, []() {  // Prometheus, auth required
    if (!requireAuth()) return;
    String m;
    m += "xoads_queries_total " + String((unsigned long)stats.total) + "\n";
    m += "xoads_blocked_total " + String((unsigned long)stats.blocked) + "\n";
    m += "xoads_cached_total " + String((unsigned long)stats.cached) + "\n";
    m += "xoads_servfail_total " + String((unsigned long)stats.servfail) + "\n";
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
}

// ------------------------------------------------------------ boot / loop --
static void startSetupAp() {
  setupMode = true;
  WiFi.mode(WIFI_AP_STA);  // STA side lets the portal scan networks
  WiFi.softAP(SETUP_AP_SSID, SETUP_AP_PASS);
  captiveDns.setErrorReplyCode(DNSReplyCode::NoError);
  captiveDns.start(53, "*", WiFi.softAPIP());
  Serial.printf("Setup AP '%s' (senha '%s') -> http://192.168.4.1\n",
                SETUP_AP_SSID, SETUP_AP_PASS);
}
static bool connectWifi() {
  WiFi.mode(WIFI_STA);
  WiFi.setHostname(DEVICE_HOSTNAME);
  WiFi.setAutoReconnect(true);
  WiFi.setSleep(false);  // modem sleep adds DNS latency spikes; ~0.5 W either way
  IPAddress ip, gw, mask;
  if (cfg.staticIp.length() && ip.fromString(cfg.staticIp) &&
      gw.fromString(cfg.gateway) && mask.fromString(cfg.netmask))
    WiFi.config(ip, gw, mask, gw);
  WiFi.begin(cfg.ssid.c_str(), cfg.wifiPass.c_str());
  uint32_t deadline = millis() + 30000;
  while (WiFi.status() != WL_CONNECTED && (int32_t)(millis() - deadline) < 0) {
    esp_task_wdt_reset();
    delay(200);
  }
  return WiFi.status() == WL_CONNECTED;
}

void setup() {
  Serial.begin(115200);
  bootMs = millis();
  pinMode(PIN_BOOT_BUTTON, INPUT_PULLUP);
  pinMode(PIN_STATUS_LED, OUTPUT);
  esp_task_wdt_config_t wdt = {.timeout_ms = 30000, .idle_core_mask = 0,
                               .trigger_panic = true};
  esp_task_wdt_init(&wdt);
  esp_task_wdt_add(nullptr);

  loadConfig();
  loadStats();
  gBlocklist.begin();
  Serial.printf("Xô Ads v%s — blocklist: %lu domínios\n", FW_VERSION,
                (unsigned long)gBlocklist.count());

  if (!cfg.ssid.length() || !connectWifi()) {
    startSetupAp();
  } else {
    Serial.printf("Wi-Fi OK, IP %s — aponte o DNS do roteador para cá\n",
                  WiFi.localIP().toString().c_str());
    configTime(-3 * 3600, 0, "pool.ntp.org", "time.google.com");
    dnsUdp.begin(DNS_PORT);
    upstreamUdp.begin(0);
    dnsTcp.begin();
    dnsTcp.setNoDelay(true);
    if (MDNS.begin(DEVICE_HOSTNAME)) {
      MDNS.addService("http", "tcp", 80);
      MDNS.addService("domain", "udp", 53);
    }
  }
  setupWeb();
  lastStatsPersist = millis();
}

static uint32_t lastWifiCheck = 0, wifiDownSince = 0, lastListCheck = 0;
static uint32_t buttonDownSince = 0, lastLedToggle = 0;
static bool ledOn = false;

void loop() {
  esp_task_wdt_reset();
  server.handleClient();
  if (setupMode) {
    captiveDns.processNextRequest();
  } else {
    pollDnsUdp();
    pollUpstream();
    pollPendingTimeouts();
    pollDnsTcp();
  }

  uint32_t now = millis();
  // LED: slow blink in setup, brief blink each second when healthy.
  uint32_t period = setupMode ? 600 : 1000;
  if (now - lastLedToggle >= period) {
    lastLedToggle = now;
    ledOn = setupMode ? !ledOn : true;
    digitalWrite(PIN_STATUS_LED, (ledOn != (LED_ACTIVE_LOW != 0)) ? HIGH : LOW);
    if (!setupMode) { delay(30); digitalWrite(PIN_STATUS_LED, LED_ACTIVE_LOW ? HIGH : LOW); }
  }
  // BOOT held 5 s = factory reset.
  if (digitalRead(PIN_BOOT_BUTTON) == LOW) {
    if (!buttonDownSince) buttonDownSince = now;
    else if (now - buttonDownSince > 5000) factoryReset();
  } else buttonDownSince = 0;

  if (!setupMode && now - lastWifiCheck > 10000) {
    lastWifiCheck = now;
    if (WiFi.status() != WL_CONNECTED) {
      if (!wifiDownSince) wifiDownSince = now;
      // After 60 s offline, open the recovery AP so the owner can fix
      // Wi-Fi settings without a factory reset; DNS keeps trying STA.
      if (now - wifiDownSince > 60000 && !recoveryAp) {
        recoveryAp = true;
        WiFi.mode(WIFI_AP_STA);
        WiFi.softAP(SETUP_AP_SSID, SETUP_AP_PASS);
        Serial.println("Recovery AP aberto (Wi-Fi caiu).");
      }
      WiFi.reconnect();
    } else {
      wifiDownSince = 0;
      if (recoveryAp) {
        recoveryAp = false;
        WiFi.softAPdisconnect(true);
        WiFi.mode(WIFI_STA);
      }
    }
  }
  if (now - lastStatsPersist > STATS_PERSIST_MS) persistStats();
  // Weekly blocklist auto-update when a URL is configured and NTP is sane.
  if (!setupMode && cfg.blocklistUrl.length() && now - lastListCheck > 3600000UL) {
    lastListCheck = now;
    prefs.begin("xoads", true);
    unsigned long updated = prefs.getULong("blupdated", 0);
    prefs.end();
    time_t t = time(nullptr);
    if (t > 1700000000 && (unsigned long)t - updated > 7UL * 86400UL) {
      String msg;
      downloadBlocklist(msg);
      Serial.println(msg);
    }
  }
  delay(1);  // yield to Wi-Fi stack; DNS polling stays sub-millisecond-ish
}
