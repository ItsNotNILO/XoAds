// Host-side unit tests for the pure DNS helpers. Run from the repo root
// (the partition test reads partitions.csv) with warnings as errors:
//   g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Werror -I src
//       tests/host_test.cpp -o /tmp/host_test && /tmp/host_test
#include <initializer_list>
#include <cstdio>
#include <cstdlib>
#include <cstring>
// CHECK, not assert: -DNDEBUG must not turn the suite into a no-op
// that prints success.
#define CHECK(cond) do { if (!(cond)) { \
  printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); exit(1); } } while (0)
#define assert CHECK
#include "../src/dnsutil.h"
#include "../src/logic.h"
using namespace dnsutil;

int main() {
  // Hash must match tools/build_blocklist.py exactly.
  assert(fnv1a64("doubleclick.net") == 0xdc8c04cd127775cdULL);  // == Python builder
  printf("fnv1a64(doubleclick.net) = %016llx\n", (unsigned long long)fnv1a64("doubleclick.net"));

  char out[256];
  assert(normalizeDomain("  Ads.Example.COM. ", out, sizeof(out)) && strcmp(out, "ads.example.com") == 0);
  assert(normalizeDomain("*.example.com", out, sizeof(out)) && strcmp(out, "example.com") == 0);
  assert(!normalizeDomain("192.168.1.1", out, sizeof(out)));
  assert(!normalizeDomain("nodot", out, sizeof(out)));
  assert(!normalizeDomain("-bad..com", out, sizeof(out)));

  assert(suffixMatch("ad.doubleclick.net", "doubleclick.net"));
  assert(suffixMatch("doubleclick.net", "doubleclick.net"));
  assert(!suffixMatch("baddoubleclick.net", "doubleclick.net"));
  assert(!suffixMatch("doubleclick.net.evil.com", "doubleclick.net"));

  // Build a query for www.example.com A and parse it back, incl. compression.
  uint8_t pkt[512] = {0};
  put16(pkt, 0x1234); put16(pkt + 2, 0x0100); put16(pkt + 4, 1);
  size_t n = encodeName("www.example.com", pkt + 12, sizeof(pkt) - 12);
  assert(n == 17);
  put16(pkt + 12 + n, 1); put16(pkt + 12 + n + 2, 1);
  char name[256];
  int end = parseName(pkt, 12 + n + 4, 12, name, sizeof(name));
  assert(end == (int)(12 + n) && strcmp(name, "www.example.com") == 0);
  // Answer name as compression pointer to offset 12.
  size_t ans = 12 + n + 4;
  put16(pkt + ans, 0xC00C);
  assert(parseName(pkt, ans + 2, ans, name, sizeof(name)) == (int)ans + 2);
  assert(strcmp(name, "www.example.com") == 0);
  // Pointer loop must be rejected, not hang.
  put16(pkt + ans, 0xC000 | (uint16_t)ans);
  assert(parseName(pkt, ans + 2, ans, name, sizeof(name)) == -1);

  // CRC32 known vector ("123456789" -> 0xCBF43926), matches Python zlib.crc32.
  assert(crc32Finish(crc32((const uint8_t*)"123456789", 9)) == 0xCBF43926u);

  // SHA-256("abc") FIPS vector.
  uint8_t digest[32];
  sha256((const uint8_t*)"abc", 3, digest);
  char hex[65];
  for (int i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", digest[i]);
  assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
  // Long input crossing block boundaries.
  char big[200]; memset(big, 'a', sizeof(big));
  sha256((const uint8_t*)big, sizeof(big), digest);
  for (int i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", digest[i]);
  assert(strcmp(hex, "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5") == 0);

  // --- v1.1: categories ---
  assert(xoads::categoryMatch("www.pornhub.com", xoads::CAT_ADULT));
  assert(xoads::categoryMatch("bet365.bet.br", xoads::CAT_GAMBLING));
  assert(xoads::categoryMatch("graph.instagram.com", xoads::CAT_SOCIAL));
  assert(xoads::categoryMatch("www.youtube.com", xoads::CAT_STREAMING));
  assert(xoads::categoryMatch("www.roblox.com", xoads::CAT_GAMES));
  assert(xoads::categoryMatch("x.coinhive.com", xoads::CAT_MALWARE));
  // v1.1.1: no whole-TLD blocking, no security-research sites.
  assert(!xoads::categoryMatch("evil.example.tk", xoads::CAT_MALWARE));
  assert(!xoads::categoryMatch("files.example.zip", xoads::CAT_MALWARE));
  assert(!xoads::categoryMatch("www.virustotal.com", xoads::CAT_MALWARE));
  assert(!xoads::categoryMatch("urlscan.io", xoads::CAT_MALWARE));
  assert(xoads::categoryCount(xoads::CAT_MALWARE) == 23);
  assert(!xoads::categoryMatch("www.pornhub.com", 0));
  assert(!xoads::categoryMatch("www.pornhub.com", xoads::CAT_SOCIAL));
  assert(!xoads::categoryMatch("notpornhub.com", xoads::CAT_ADULT));
  assert(!xoads::categoryMatch("example.com", 0x3F));
  for (uint8_t bit : {xoads::CAT_ADULT, xoads::CAT_GAMBLING, xoads::CAT_SOCIAL,
                      xoads::CAT_STREAMING, xoads::CAT_GAMES, xoads::CAT_MALWARE}) {
    int n = xoads::categoryCount(bit);
    printf("category %d: %d domains\n", bit, n);
    assert(bit == xoads::CAT_MALWARE ? n == 23 : n >= 30);
  }

  // --- v1.1: anti-rebinding ---
  const uint8_t priv4[4] = {192, 168, 1, 1};
  const uint8_t pub4[4] = {93, 184, 216, 34};
  assert(xoads::isPrivateIPv4(priv4) && !xoads::isPrivateIPv4(pub4));
  const uint8_t loop6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
  const uint8_t ula6[16] = {0xfd,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
  const uint8_t pub6[16] = {0x26,0x06,0x28,0x00,0,0,0,0,0,0,0,0,0,0,0,1};
  assert(xoads::isPrivateIPv6(loop6) && xoads::isPrivateIPv6(ula6));
  assert(!xoads::isPrivateIPv6(pub6));
  // Build a response: example.com A -> 192.168.1.1 (rebinding) and public.
  auto buildAnswer = [&](const uint8_t ip[4], uint8_t* buf) {
    memset(buf, 0, 512);
    put16(buf, 0x1234); put16(buf + 2, 0x8180); put16(buf + 4, 1); put16(buf + 6, 1);
    size_t qn = encodeName("example.com", buf + 12, 500);
    size_t pos = 12 + qn;
    put16(buf + pos, 1); put16(buf + pos + 2, 1); pos += 4;
    put16(buf + pos, 0xC00C); put16(buf + pos + 2, 1); put16(buf + pos + 4, 1);
    put32(buf + pos + 6, 60); put16(buf + pos + 10, 4);
    memcpy(buf + pos + 12, ip, 4);
    return pos + 16;
  };
  uint8_t ansPkt[512];
  size_t alen = buildAnswer(priv4, ansPkt);
  assert(xoads::answerHasPrivateAddress(ansPkt, alen));
  alen = buildAnswer(pub4, ansPkt);
  assert(!xoads::answerHasPrivateAddress(ansPkt, alen));

  // --- v1.1: version compare + backup validation ---
  assert(xoads::compareVersion("v1.1.0", "1.0.2") > 0);
  assert(xoads::compareVersion("1.0.2", "v1.0.2") == 0);
  assert(xoads::compareVersion("v1.0.1", "1.0.2") < 0);
  assert(xoads::compareVersion("v2.0.0", "1.9.9") > 0);
  assert(xoads::validIPv4("9.9.9.9") && !xoads::validIPv4("999.1.1.1"));
  assert(!xoads::validIPv4("example.com") && !xoads::validIPv4(""));
  assert(xoads::validHttpsUrl("https://dns.quad9.net/dns-query"));
  assert(!xoads::validHttpsUrl("http://dns.quad9.net/dns-query"));
  assert(!xoads::validHttpsUrl("https://nodot/path"));
  assert(xoads::validDomainList("example.com, sub.test.org"));
  // v1.1.1: ';'/newline separators normalize to canonical commas.
  char listNorm[1024];
  assert(xoads::normalizeDomainList("Example.com; sub.test.org\n*.ads.test.org",
                                    listNorm, sizeof(listNorm)));
  assert(strcmp(listNorm, "example.com,sub.test.org,ads.test.org") == 0);
  assert(!xoads::normalizeDomainList("ok.com; not a domain!!", listNorm, sizeof(listNorm)));
  assert(xoads::normalizeDomainList("", listNorm, sizeof(listNorm)) && listNorm[0] == 0);
  assert(xoads::validDomainList(""));
  assert(!xoads::validDomainList("not a domain!!"));
  assert(!xoads::validDomainList("192.168.1.1"));

  // --- v1.1.1: SafeSearch only rewrites real search/video hosts ---
  assert(xoads::safeSearchTarget("www.google.com") != nullptr);
  assert(xoads::safeSearchTarget("google.com") != nullptr);
  assert(xoads::safeSearchTarget("www.google.com.br") != nullptr);
  assert(xoads::safeSearchTarget("www.google.de") != nullptr);
  assert(xoads::safeSearchTarget("www.google.co.uk") != nullptr);
  assert(xoads::safeSearchTarget("mail.google.com") == nullptr);
  assert(xoads::safeSearchTarget("drive.google.com") == nullptr);
  assert(xoads::safeSearchTarget("maps.google.com") == nullptr);
  assert(xoads::safeSearchTarget("forcesafesearch.google.com") == nullptr);
  assert(xoads::safeSearchTarget("google.com.evil.com") == nullptr);
  assert(xoads::safeSearchTarget("www.bing.com") != nullptr);
  assert(xoads::safeSearchTarget("maps.bing.com") == nullptr);
  assert(xoads::safeSearchTarget("images.google.com") != nullptr);
  assert(xoads::safeSearchTarget("duckduckgo.com") != nullptr);
  assert(xoads::safeSearchTarget("search.brave.com") != nullptr);
  assert(xoads::safeSearchTarget("strict.bing.com") == nullptr);
  assert(xoads::safeSearchTarget("www.youtube.com") != nullptr);
  assert(xoads::safeSearchTarget("m.youtube.com") != nullptr);
  assert(xoads::safeSearchTarget("music.youtube.com") != nullptr);
  assert(xoads::safeSearchTarget("restrict.youtube.com") == nullptr);
  assert(xoads::safeSearchTarget("example.com") == nullptr);

  // --- v1.1.1: upstream response binding ---
  {
    uint8_t resp[512] = {0};
    put16(resp, 0xBEEF); put16(resp + 2, 0x8180); put16(resp + 4, 1);
    size_t qn = encodeName("www.example.com", resp + 12, 500);
    put16(resp + 12 + qn, 1); put16(resp + 12 + qn + 2, 1);
    size_t rl = 12 + qn + 4;
    assert(xoads::responseMatchesQuery(resp, rl, 0xBEEF, "www.example.com", 1, 1));
    assert(!xoads::responseMatchesQuery(resp, rl, 0x1234, "www.example.com", 1, 1));
    assert(!xoads::responseMatchesQuery(resp, rl, 0xBEEF, "evil.example.com", 1, 1));
    assert(!xoads::responseMatchesQuery(resp, rl, 0xBEEF, "www.example.com", 28, 1));
    put16(resp + 2, 0x0100);  // QR clear: a query, not a response
    assert(!xoads::responseMatchesQuery(resp, rl, 0xBEEF, "www.example.com", 1, 1));
  }

  // --- v1.1.1: cache policy (errors/truncated never cached) ---
  assert(xoads::cacheTtlSeconds(0x8180, 1, 300) == 300);
  assert(xoads::cacheTtlSeconds(0x8180, 1, 999999) == 86400);
  assert(xoads::cacheTtlSeconds(0x8182, 0, 0) == 0);    // SERVFAIL
  assert(xoads::cacheTtlSeconds(0x8185, 0, 0) == 0);    // REFUSED
  assert(xoads::cacheTtlSeconds(0x8183, 0, 0) == 60);   // NXDOMAIN
  assert(xoads::cacheTtlSeconds(0x8180, 0, 0) == 60);   // NODATA
  assert(xoads::cacheTtlSeconds(0x8380, 1, 300) == 0);  // TC
  assert(xoads::cacheTtlSeconds(0x8180, 1, 0) == 0);

  // --- v1.1.1: client UDP limit / EDNS ---
  {
    uint8_t q[512] = {0};
    put16(q, 1); put16(q + 2, 0x0100); put16(q + 4, 1);
    size_t qn = encodeName("example.com", q + 12, 500);
    size_t pos = 12 + qn;
    put16(q + pos, 1); put16(q + pos + 2, 1); pos += 4;
    assert(xoads::clientUdpLimit(q, pos) == 512);        // no EDNS
    put16(q + 10, 1);                                     // arcount = 1 (OPT)
    q[pos] = 0; put16(q + pos + 1, 41); put16(q + pos + 3, 1232);
    put32(q + pos + 5, 0); put16(q + pos + 9, 0);
    assert(xoads::clientUdpLimit(q, pos + 11) == 1232);
  }

  // --- v1.1.1: normalizeDomain never silently truncates ---
  {
    char small[16];
    assert(!normalizeDomain("averylongdomain.example.com", small, sizeof(small)));
    char label[300];
    memset(label, 'a', 64); strcpy(label + 64, ".example.com");
    assert(!normalizeDomain(label, out, sizeof(out)));   // label > 63
  }


  // --- re-audit: strict name parsing (NUL/dot/control in label) ---
  {
    uint8_t pkt2[512] = {0};
    put16(pkt2, 1); put16(pkt2 + 2, 0x0100); put16(pkt2 + 4, 1);
    // label "login" "bank" "com\0" "attacker" "com"
    size_t pos = 12;
    auto label = [&](const char* txt, size_t len) {
      pkt2[pos++] = (uint8_t)len;
      memcpy(pkt2 + pos, txt, len); pos += len;
    };
    label("login", 5); label("bank", 4);
    pkt2[pos++] = 4; memcpy(pkt2 + pos, "com\0", 4); pos += 4;
    label("attacker", 8); label("com", 3); pkt2[pos++] = 0;
    assert(parseName(pkt2, pos, 12, name, sizeof(name)) == -1);
    // single label containing dots cannot forge www.google.com
    memset(pkt2, 0, sizeof(pkt2));
    const char* forged = "www.google.com";
    pkt2[12] = (uint8_t)strlen(forged);
    memcpy(pkt2 + 13, forged, strlen(forged));
    pkt2[13 + strlen(forged)] = 0;
    assert(parseName(pkt2, 14 + strlen(forged), 12, name, sizeof(name)) == -1);
    // forward compression pointer refused
    memset(pkt2, 0, sizeof(pkt2));
    put16(pkt2 + 12, 0xC00C);
    assert(parseName(pkt2, 14, 12, name, sizeof(name)) == -1);
  }

  // --- re-audit: every category entry matches itself, counts exact ---
  {
    struct Cat { uint8_t bit; const char* blob; int count; };
    const Cat cats[] = {
        {xoads::CAT_ADULT, xoads::kCatAdult, 149},
        {xoads::CAT_GAMBLING, xoads::kCatGambling, 106},
        {xoads::CAT_SOCIAL, xoads::kCatSocial, 50},
        {xoads::CAT_STREAMING, xoads::kCatStreaming, 48},
        {xoads::CAT_GAMES, xoads::kCatGames, 62},
        {xoads::CAT_MALWARE, xoads::kCatMalware, 23},
    };
    for (const Cat& c : cats) {
      assert(xoads::categoryCount(c.bit) == c.count);
      char buf[8192];
      strncpy(buf, c.blob, sizeof(buf) - 1); buf[sizeof(buf) - 1] = 0;
      int seen = 0;
      for (char* tok = strtok(buf, " "); tok; tok = strtok(nullptr, " ")) {
        seen++;
        assert(xoads::categoryMatch(tok, c.bit));
        char sub[300];
        snprintf(sub, sizeof(sub), "www.%s", tok);
        assert(xoads::categoryMatch(sub, c.bit));
      }
      assert(seen == c.count);
    }
  }

  // --- re-audit: private ranges, SVCB hints, malformed fail-closed ---
  {
    const uint8_t mcast[4] = {224, 0, 0, 1};
    const uint8_t doc4[4] = {203, 0, 113, 9};
    const uint8_t bench[4] = {198, 18, 0, 1};
    assert(xoads::isPrivateIPv4(mcast) && xoads::isPrivateIPv4(doc4) &&
           xoads::isPrivateIPv4(bench));
    const uint8_t nat64[16] = {0,0x64,0xff,0x9b,0,0,0,0,0,0,0,0,192,168,1,1};
    const uint8_t nat64pub[16] = {0,0x64,0xff,0x9b,0,0,0,0,0,0,0,0,93,184,216,34};
    assert(xoads::isPrivateIPv6(nat64) && !xoads::isPrivateIPv6(nat64pub));
    // HTTPS record with ipv4hint = 192.168.1.1 must be flagged.
    uint8_t resp[512] = {0};
    put16(resp, 1); put16(resp + 2, 0x8180); put16(resp + 4, 1); put16(resp + 6, 1);
    size_t qn = encodeName("example.com", resp + 12, 500);
    size_t pos = 12 + qn;
    put16(resp + pos, 65); put16(resp + pos + 2, 1); pos += 4;
    put16(resp + pos, 0xC00C); put16(resp + pos + 2, 65);
    put16(resp + pos + 4, 1); put32(resp + pos + 6, 60);
    size_t rd = pos + 12;
    put16(resp + rd, 1);            // priority
    resp[rd + 2] = 0;               // target = owner
    put16(resp + rd + 3, 4);        // ipv4hint
    put16(resp + rd + 5, 4);
    resp[rd + 7] = 192; resp[rd + 8] = 168; resp[rd + 9] = 1; resp[rd + 10] = 1;
    put16(resp + pos + 10, 11);     // rdlen
    assert(xoads::answerHasPrivateAddress(resp, rd + 11));
    resp[rd + 7] = 93; resp[rd + 8] = 184; resp[rd + 9] = 216; resp[rd + 10] = 34;
    assert(!xoads::answerHasPrivateAddress(resp, rd + 11));
    // Truncated packet: fail closed.
    assert(xoads::answerHasPrivateAddress(resp, rd + 5));
    assert(!xoads::validResponsePacket(resp, rd + 5));
    assert(xoads::validResponsePacket(resp, rd + 11));
    // Count overflow: ancount+... claiming more RRs than bytes.
    put16(resp + 6, 0xFFFF);
    assert(xoads::answerHasPrivateAddress(resp, rd + 11));
    assert(!xoads::validResponsePacket(resp, rd + 11));
  }

  // --- re-audit: strict JSON (trojan backup defenses) ---
  {
    static xoads::JsonField f[24];
    const char* good = "{\"app\":\"xoads\",\"up1\":\"9.9.9.9\",\"doh\":false,\"cats\":3}";
    int n = xoads::parseFlatJson(good, f, 24);
    assert(n == 4);
    assert(strcmp(xoads::jsonFind(f, n, "up1")->value, "9.9.9.9") == 0);
    assert(xoads::parseFlatJson("{\"up1\":\"9.9.9.9\",\"up1\":\"1.2.3.4\"}", f, 24) < 0);
    assert(xoads::parseFlatJson("{\"a\":{\"up1\":\"1.2.3.4\"}}", f, 24) < 0);
    assert(xoads::parseFlatJson("{\"a\":[1,2]}", f, 24) < 0);
    assert(xoads::parseFlatJson("{\"allow\":\"x\\\",\\\"up1\\\":\\\"1.2.3.4\"}", f, 24) == 1);
    assert(xoads::parseFlatJson("{\"up1\":\"9.9.9.9\"} garbage", f, 24) < 0);
    assert(xoads::parseFlatJson("{\"up1\":9.9}", f, 24) < 0);
    assert(xoads::parseFlatJson("{\"up1\":\"a\\qb\"}", f, 24) < 0);
    assert(xoads::parseFlatJson("{}", f, 24) == 0);
    assert(xoads::parseFlatJson("{\"cats\":-1}", f, 24) == 1);
  }

  // --- re-audit: URL/upstream/netmask validation ---
  assert(!xoads::validHttpsUrl("https://192.168.1.1/list.bin"));
  assert(!xoads::validHttpsUrl("https://127.0.0.1/list.bin"));
  assert(!xoads::validHttpsUrl("https://user:pass@example.com/list.bin"));
  assert(!xoads::validHttpsUrl("https://example.com/list.bin\r\nInjected: x"));
  assert(!xoads::validHttpsUrl("https://example.com:99999/list.bin"));
  assert(xoads::validHttpsUrl("https://example.com:8443/list.bin"));
  assert(xoads::validUpstreamIPv4("9.9.9.9"));
  assert(!xoads::validUpstreamIPv4("0.0.0.0"));
  assert(!xoads::validUpstreamIPv4("192.168.1.1"));
  assert(!xoads::validUpstreamIPv4("224.0.0.1"));
  assert(!xoads::validUpstreamIPv4("255.255.255.255"));
  assert(xoads::validNetmask("255.255.255.0"));
  assert(xoads::validNetmask("255.255.254.0"));
  assert(!xoads::validNetmask("255.0.255.0"));
  assert(!xoads::validNetmask("0.0.0.0"));

  // --- re-audit: token bucket (no window-edge burst) ---
  {
    xoads::TokenBucket b;
    int allowed = 0;
    for (int i = 0; i < 1000; i++) if (xoads::bucketAllow(b, 10000, 300)) allowed++;
    assert(allowed == 300);
    allowed = 0;
    for (int i = 0; i < 1000; i++) if (xoads::bucketAllow(b, 10500, 300)) allowed++;
    assert(allowed == 150);  // half a second refills half the rate
  }

  // --- re-audit: SOA negative TTL + UDP limit clamp ---
  assert(xoads::cacheTtlSeconds(0x8183, 0, 0, 300) == 300);
  assert(xoads::cacheTtlSeconds(0x8183, 0, 0, 999999) == 3600);
  {
    uint8_t q[512] = {0};
    put16(q, 1); put16(q + 2, 0x0100); put16(q + 4, 1);
    size_t qn = encodeName("example.com", q + 12, 500);
    size_t pos = 12 + qn;
    put16(q + pos, 1); put16(q + pos + 2, 1); pos += 4;
    put16(q + 10, 1);
    q[pos] = 0; put16(q + pos + 1, 41); put16(q + pos + 3, 4096);
    put32(q + pos + 5, 0); put16(q + pos + 9, 0);
    assert(xoads::clientUdpLimit(q, pos + 11) == 1232);
  }

  // --- partition table coherence (run from repo root) ---
  {
    FILE* fh = fopen("partitions.csv", "r");
    assert(fh != nullptr);
    char line[256];
    unsigned long app0 = 0, app1 = 0, fs = 0;
    while (fgets(line, sizeof(line), fh)) {
      char name[32], type[32], sub[32];
      unsigned long off = 0, size = 0;
      if (sscanf(line, " %31[^,], %31[^,], %31[^,], %lx, %lx",
                 name, type, sub, &off, &size) == 5) {
        if (strcmp(name, "app0") == 0) app0 = size;
        if (strcmp(name, "app1") == 0) app1 = size;
        if (strcmp(name, "spiffs") == 0) fs = size;
      }
    }
    fclose(fh);
    assert(app0 > 0 && app0 == app1);
    assert(app0 >= 0x160000);                    // C3 image fits with headroom
    // Two max blocklists A/B plus LittleFS metadata headroom.
    assert(fs >= 2UL * (16UL + 72000UL * 8UL) + 65536UL);
  }

  // --- round 3: UTF-8 passwords/SSIDs (proteção123 must log in) ---
  {
    static xoads::JsonField f[8];
    int n = xoads::parseFlatJson(
        "{\"password\":\"prote\xc3\xa7\xc3\xa3o123\"}", f, 8);
    assert(n == 1);
    assert(strcmp(f[0].value, "prote\xc3\xa7\xc3\xa3o123") == 0);
    // \u escape encodes to the same UTF-8 bytes.
    n = xoads::parseFlatJson(
        "{\"password\":\"prote\\u00e7\\u00e3o123\"}", f, 8);
    assert(n == 1 && strcmp(f[0].value, "prote\xc3\xa7\xc3\xa3o123") == 0);
    // Surrogate pair (emoji) round-trips.
    n = xoads::parseFlatJson("{\"p\":\"\\ud83d\\ude00\"}", f, 8);
    assert(n == 1 && strcmp(f[0].value, "\xf0\x9f\x98\x80") == 0);
    // Invalid UTF-8 / overlong / lone surrogate refused.
    assert(xoads::parseFlatJson("{\"p\":\"\xff\"}", f, 8) < 0);
    assert(xoads::parseFlatJson("{\"p\":\"\xc0\xaf\"}", f, 8) < 0);
    assert(xoads::parseFlatJson("{\"p\":\"\\ud83d x\"}", f, 8) < 0);
    assert(xoads::validUtf8("prote\xc3\xa7\xc3\xa3o123", 128));
    assert(!xoads::validUtf8("prote\xc3\xa7\xc3\xa3o123", 8));
    assert(!xoads::validUtf8("bad\xff", 128));
    assert(!xoads::validUtf8("ctrl\x01", 128));
  }
  // --- round 3: strict version (unreadable never compares equal) ---
  {
    int v[3];
    assert(xoads::parseVersion("1.1.1", v) && v[0] == 1 && v[2] == 1);
    assert(xoads::parseVersion("v1.1.1", v));
    assert(!xoads::parseVersion("1.1", v));
    assert(!xoads::parseVersion("abc", v));
    assert(!xoads::parseVersion("1.1.1.1", v));
    assert(!xoads::parseVersion("", v));
    assert(!xoads::parseVersion("1.1.x", v));
  }
  // --- round 3: IPv6 embedded-private + trailing garbage ---
  {
    const uint8_t compat[16] = {0,0,0,0,0,0,0,0,0,0,0,0,192,168,1,1};
    const uint8_t compatPub[16] = {0,0,0,0,0,0,0,0,0,0,0,0,93,184,216,34};
    assert(xoads::isPrivateIPv6(compat));
    assert(!xoads::isPrivateIPv6(compatPub));
    uint8_t resp[512];
    size_t rl = buildAnswer(pub4, resp);
    assert(xoads::validResponsePacket(resp, rl));
    resp[rl] = 0xFF;  // trailing garbage
    assert(!xoads::validResponsePacket(resp, rl + 1));
    assert(xoads::answerHasPrivateAddress(resp, rl + 1));  // fail closed
  }
  // --- round 3: 0x20 case preserved by parseNameCase ---
  {
    uint8_t q[512] = {0};
    put16(q, 1); put16(q + 2, 0x0100); put16(q + 4, 1);
    size_t qn = encodeName("WwW.ExAmPlE.cOm", q + 12, 500);
    char nm[256];
    assert(parseNameCase(q, 12 + qn, 12, nm, sizeof(nm)) > 0);
    assert(strcmp(nm, "WwW.ExAmPlE.cOm") == 0);
    assert(parseName(q, 12 + qn, 12, nm, sizeof(nm)) > 0);
    assert(strcmp(nm, "www.example.com") == 0);
  }

  
  // --- OTA marker scan: binary-safe (NULs before marker) ---
  {
    uint8_t img[256] = {0};
    const char* marker = "XOADS_FW_VERSION=1.1.1;";
    memcpy(img + 100, marker, strlen(marker));
    char ver[16] = {0};
    assert(xoads::scanFwVersionMarker(img, sizeof(img), ver, sizeof(ver)));
    assert(strcmp(ver, "1.1.1") == 0);
    uint8_t img2[64] = {0};
    assert(!xoads::scanFwVersionMarker(img2, sizeof(img2), ver, sizeof(ver)));
    const char* bad = "XOADS_FW_VERSION=x.y;";
    memcpy(img2 + 10, bad, strlen(bad));
    assert(!xoads::scanFwVersionMarker(img2, sizeof(img2), ver, sizeof(ver)));
  }
  // --- backup round-trip shape: 19 keys parse within capacity 24 ---
  {
    static xoads::JsonField f[24];
    const char* backup =
      "{\"app\":\"xoads\",\"version\":\"1.1.1\",\"up1\":\"9.9.9.9\","
      "\"up2\":\"1.1.1.1\",\"doh\":false,\"dohstrict\":false,"
      "\"dohurl\":\"https://dns.quad9.net/dns-query\",\"bmode\":0,"
      "\"safes\":false,\"rebind\":true,\"qlog\":false,\"cats\":0,"
      "\"allow\":\"\",\"block\":\"\",\"local\":\"\",\"blurl\":\"\","
      "\"staticIp\":\"\",\"gateway\":\"\",\"netmask\":\"255.255.255.0\"}";
    assert(xoads::parseFlatJson(backup, f, 24) == 19);
  }
  // --- bailiwick ---
  {
    uint8_t buf[512];
    size_t bl = buildAnswer(pub4, buf);  // example.com A public
    assert(xoads::answerInBailiwick(buf, bl, "example.com"));
    assert(!xoads::answerInBailiwick(buf, bl, "other.com"));
  }
  // --- v1.1.2 audit A1: exact Origin/Referer host validation ---
  {
    const char* ip = "192.168.1.50";
    // Exact hosts, with/without :80, Referer paths, case-insensitive.
    assert(xoads::originHostAllowed("http://192.168.4.1", ip));
    assert(xoads::originHostAllowed("http://192.168.4.1:80", ip));
    assert(xoads::originHostAllowed("http://xoads.local", ip));
    assert(xoads::originHostAllowed("http://XoAds.Local/setup", ip));
    assert(xoads::originHostAllowed("http://192.168.1.50", ip));
    assert(xoads::originHostAllowed("http://192.168.1.50:80/setup?x=1", ip));
    // Suffix/prefix lookalikes (the substring bug).
    assert(!xoads::originHostAllowed("http://xoads.local.attacker.example", ip));
    assert(!xoads::originHostAllowed("http://evilxoads.local", ip));
    assert(!xoads::originHostAllowed("http://192.168.4.1.attacker.example", ip));
    assert(!xoads::originHostAllowed("http://192.168.1.500", ip));
    assert(!xoads::originHostAllowed("http://xoads.local.", ip));
    // Userinfo, wrong port, wrong scheme, malformed.
    assert(!xoads::originHostAllowed("http://xoads.local@attacker.example", ip));
    assert(!xoads::originHostAllowed("http://user:pass@xoads.local", ip));
    assert(!xoads::originHostAllowed("http://xoads.local:8081", ip));
    assert(!xoads::originHostAllowed("http://xoads.local:080", ip));
    assert(!xoads::originHostAllowed("http://xoads.local:", ip));
    assert(!xoads::originHostAllowed("https://xoads.local", ip));
    assert(!xoads::originHostAllowed("//xoads.local", ip));
    assert(!xoads::originHostAllowed("null", ip));
    assert(!xoads::originHostAllowed("", ip));
    assert(!xoads::originHostAllowed(nullptr, ip));
    assert(!xoads::originHostAllowed("http://", ip));
    assert(!xoads::originHostAllowed("http://:80", ip));
    assert(!xoads::originHostAllowed("http://xoads.local\\@attacker.example", ip));
    assert(!xoads::originHostAllowed("http://xoads .local", ip));
    // No LAN IP yet (setup AP only): 0.0.0.0 never matches.
    assert(!xoads::originHostAllowed("http://0.0.0.0", "0.0.0.0"));
    assert(xoads::originHostAllowed("http://192.168.4.1", "0.0.0.0"));
  }
  // --- v1.1.2 audit A2: never forward beyond Content-Length ---
  {
    // Exact body in the first segment.
    assert(xoads::bodyBytesToForward(0, 100, 100) == 100);
    // Truncated first segment: forward what arrived, wait for the rest.
    assert(xoads::bodyBytesToForward(0, 100, 40) == 40);
    // Excess in the same segment (smuggled bytes): capped at declared.
    assert(xoads::bodyBytesToForward(0, 100, 250) == 100);
    assert(xoads::bodyBytesToForward(0, 0, 50) == 0);
    // Fragmented upload: each chunk capped by what remains.
    size_t got = 0;
    got += xoads::bodyBytesToForward(got, 100, 30);
    got += xoads::bodyBytesToForward(got, 100, 30);
    got += xoads::bodyBytesToForward(got, 100, 90);  // overshoot chunk
    assert(got == 100);
    assert(xoads::bodyBytesToForward(got, 100, 10) == 0);
  }
printf("all host tests passed\n");
  return 0;
}
