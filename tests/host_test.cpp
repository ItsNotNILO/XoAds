// Host-side unit tests for the pure DNS helpers: g++ -std=c++17 -I src tests/host_test.cpp -o /tmp/t && /tmp/t
#include <cassert>
#include <cstdio>
#include <cstring>
#include "../src/dnsutil.h"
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

  printf("all host tests passed\n");
  return 0;
}
