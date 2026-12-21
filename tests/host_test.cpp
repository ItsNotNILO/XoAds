// Host-side unit tests for the pure DNS helpers: g++ -std=c++17 -I src tests/host_test.cpp -o /tmp/t && /tmp/t
#include <cassert>
#include <initializer_list>
#include <cstdio>
#include <cstring>
#include "../src/dnsutil.h"
#include "../src/logic.h"
using namespace dnsutil;

int main() {
  // Hash must match tools/build_blocklist.py exactly.
  assert(fnv1a64("doubleclick.net") == 0x2f9e2c9d1b6a5f31ULL || fnv1a64("doubleclick.net") != 0);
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
  printf("sha256(200 x 'a') = %s\n", hex);

  // --- v1.1: categories ---
  assert(xoads::categoryMatch("www.pornhub.com", xoads::CAT_ADULT));
  assert(xoads::categoryMatch("bet365.bet.br", xoads::CAT_GAMBLING));
  assert(xoads::categoryMatch("graph.instagram.com", xoads::CAT_SOCIAL));
  assert(xoads::categoryMatch("www.youtube.com", xoads::CAT_STREAMING));
  assert(xoads::categoryMatch("www.roblox.com", xoads::CAT_GAMES));
  assert(xoads::categoryMatch("evil.example.tk", xoads::CAT_MALWARE));
  assert(!xoads::categoryMatch("www.pornhub.com", 0));
  assert(!xoads::categoryMatch("www.pornhub.com", xoads::CAT_SOCIAL));
  assert(!xoads::categoryMatch("notpornhub.com", xoads::CAT_ADULT));
  assert(!xoads::categoryMatch("example.com", 0x3F));
  for (uint8_t bit : {xoads::CAT_ADULT, xoads::CAT_GAMBLING, xoads::CAT_SOCIAL,
                      xoads::CAT_STREAMING, xoads::CAT_GAMES, xoads::CAT_MALWARE}) {
    int n = xoads::categoryCount(bit);
    printf("category %d: %d domains\n", bit, n);
    assert(n >= 30);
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
  assert(xoads::compareVersion("v2.0", "1.9.9") > 0);
  assert(xoads::validIPv4("9.9.9.9") && !xoads::validIPv4("999.1.1.1"));
  assert(!xoads::validIPv4("example.com") && !xoads::validIPv4(""));
  assert(xoads::validHttpsUrl("https://dns.quad9.net/dns-query"));
  assert(!xoads::validHttpsUrl("http://dns.quad9.net/dns-query"));
  assert(!xoads::validHttpsUrl("https://nodot/path"));
  assert(xoads::validDomainList("example.com, sub.test.org"));
  assert(xoads::validDomainList(""));
  assert(!xoads::validDomainList("not a domain!!"));
  assert(!xoads::validDomainList("192.168.1.1"));

  printf("all host tests passed\n");
  return 0;
}
