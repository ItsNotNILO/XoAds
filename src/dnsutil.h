#pragma once
// Pure, host-testable helpers (no Arduino dependency).
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cctype>

namespace dnsutil {

inline uint16_t get16(const uint8_t* p) { return (uint16_t(p[0]) << 8) | p[1]; }
inline uint32_t get32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}
inline void put16(uint8_t* p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xFF; }
inline void put32(uint8_t* p, uint32_t v) {
  p[0] = v >> 24; p[1] = (v >> 16) & 0xFF; p[2] = (v >> 8) & 0xFF; p[3] = v & 0xFF;
}

// FNV-1a 64. Same function in tools/build_blocklist.py — do not change one
// without the other (blocklist .bin files would stop matching).
inline uint64_t fnv1a64(const char* s, size_t len) {
  uint64_t h = 14695981039346656037ULL;
  for (size_t i = 0; i < len; i++) {
    h ^= (uint8_t)s[i];
    h *= 1099511628211ULL;
  }
  return h;
}
inline uint64_t fnv1a64(const char* s) { return fnv1a64(s, strlen(s)); }

inline uint32_t crc32(const uint8_t* data, size_t len, uint32_t crc = 0xFFFFFFFFu) {
  // Table-driven (built once): the bitwise loop cost ~0.2-0.4 s over a
  // full blocklist validation at boot/update.
  static uint32_t table[256];
  static bool ready = false;
  if (!ready) {
    for (uint32_t i = 0; i < 256; i++) {
      uint32_t c = i;
      for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (~(c & 1) + 1));
      table[i] = c;
    }
    ready = true;
  }
  for (size_t i = 0; i < len; i++)
    crc = table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
  return crc;
}
inline uint32_t crc32Finish(uint32_t crc) { return crc ^ 0xFFFFFFFFu; }

// Lowercase, strip trailing dot / leading "*." / surrounding space.
// Returns false for anything that is not a plausible domain name.
inline bool normalizeDomain(const char* in, char* out, size_t outSize) {
  if (!in || !out || outSize < 4) return false;
  while (*in == ' ' || *in == '\t') in++;
  if (in[0] == '*' && in[1] == '.') in += 2;
  size_t n = 0;
  bool dot = false, labelStart = true;
  size_t labelLen = 0;
  for (; *in; in++) {
    if (n >= outSize - 1) {
      // Never silently truncate: leftover non-space content is an error.
      const char* rest = in;
      while (*rest == ' ' || *rest == '\t' || *rest == '\r' || *rest == '\n') rest++;
      if (*rest) return false;
      break;
    }
    char c = *in;
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '#' || c == '/' ||
        c == '^' || c == '$' || c == ':' || c == ',') break;
    c = (char)tolower((unsigned char)c);
    bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
    if (!ok) return false;
    if (c == '.') {
      if (labelStart || (n && out[n - 1] == '-')) return false;
      dot = true; labelStart = true; labelLen = 0;
    } else {
      if (labelStart && c == '-') return false;
      labelStart = false; if (++labelLen > 63) return false;
    }
    out[n++] = c;
  }
  while (n && out[n - 1] == '.') n--;  // FQDN trailing dot is fine
  out[n] = 0;
  if (n < 4 || !dot || out[n - 1] == '.') return false;
  // Reject bare IPs.
  bool ipLike = true;
  for (size_t i = 0; i < n; i++)
    if (!isdigit((unsigned char)out[i]) && out[i] != '.') { ipLike = false; break; }
  return !ipLike;
}

// True if `domain` equals `entry` or is a subdomain of it.
// This is the AdGuard "||entry^" semantics: blocking example.com also
// blocks ads.example.com, but NOT badexample.com.
inline bool suffixMatch(const char* domain, const char* entry) {
  size_t dl = strlen(domain), el = strlen(entry);
  if (el == 0 || dl < el) return false;
  if (strcmp(domain + dl - el, entry) != 0) return false;
  return dl == el || domain[dl - el - 1] == '.';
}

// Parse a (possibly compressed) DNS name at `offset` into dotted form.
// Returns offset just past the name in the original packet, or -1 on error.
// Strict on purpose: labels may only contain [a-z0-9_-]. A raw NUL, dot or
// control byte inside a label previously truncated C-string handling and
// let a LAN client poison the cache under a different name than the one
// the upstream resolved. Compression pointers must point backwards.
inline int parseNameMode(const uint8_t* pkt, size_t len, size_t offset, char* out, size_t outSize, bool preserveCase) {
  size_t pos = offset, outLen = 0;
  int next = -1, jumps = 0;
  if (outSize) out[0] = 0;
  while (true) {
    if (pos >= len) return -1;
    uint8_t l = pkt[pos];
    if (l == 0) { if (next < 0) next = (int)pos + 1; break; }
    if ((l & 0xC0) == 0xC0) {
      if (pos + 1 >= len || ++jumps > 8) return -1;
      size_t target = ((l & 0x3F) << 8) | pkt[pos + 1];
      if (target >= pos) return -1;  // pointers only to prior names
      if (next < 0) next = (int)pos + 2;
      pos = target;
      continue;
    }
    if (l & 0xC0) return -1;
    pos++;
    if (pos + l > len || outLen + l + 2 > outSize || outLen + l > 253) return -1;
    if (outLen) out[outLen++] = '.';
    for (uint8_t i = 0; i < l; i++) {
      char raw = (char)pkt[pos + i];
      char c = preserveCase ? raw : (char)tolower((unsigned char)raw);
      bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '-' || c == '_';
      if (!ok) return -1;
      out[outLen++] = c;
    }
    out[outLen] = 0;
    pos += l;
  }
  return next;
}

inline int parseName(const uint8_t* pkt, size_t len, size_t offset, char* out, size_t outSize) {
  return parseNameMode(pkt, len, offset, out, outSize, false);
}
// Original-case variant: 0x20 case randomization must be preserved when
// deciding whether two queries are truly identical (coalescing).
inline int parseNameCase(const uint8_t* pkt, size_t len, size_t offset, char* out, size_t outSize) {
  return parseNameMode(pkt, len, offset, out, outSize, true);
}
inline int skipName(const uint8_t* pkt, size_t len, size_t offset) {
  char tmp[256];
  return parseName(pkt, len, offset, tmp, sizeof(tmp));
}

// Encode dotted name as DNS labels. Returns bytes written, 0 on error.
inline size_t encodeName(const char* name, uint8_t* out, size_t outSize) {
  size_t pos = 0;
  const char* p = name;
  while (*p) {
    const char* dot = strchr(p, '.');
    size_t l = dot ? (size_t)(dot - p) : strlen(p);
    if (l == 0 || l > 63 || pos + l + 2 > outSize) return 0;
    if (p[0] == '-' || p[l - 1] == '-') return 0;
    for (size_t i = 0; i < l; i++) {
      char c = p[i];
      bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '-' || c == '_';
      if (!ok) return 0;
    }
    out[pos++] = (uint8_t)l;
    memcpy(out + pos, p, l);
    pos += l;
    p += l + (dot ? 1 : 0);
  }
  if (pos + 1 > outSize) return 0;
  out[pos++] = 0;
  return pos;
}

// Minimal SHA-256 (FIPS 180-4) for the admin password hash; the Arduino
// core no longer exposes mbedtls headers to sketches. Verified against the
// "abc" test vector in tests/host_test.cpp.
inline void sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
  static const uint32_t K[64] = {
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
  uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                   0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
  auto rotr = [](uint32_t x, int n) { return (x >> n) | (x << (32 - n)); };
  uint8_t block[128];
  size_t total = ((len + 9 + 63) / 64) * 64;
  for (size_t off = 0; off < total; off += 64) {
    for (int i = 0; i < 64; i++) {
      size_t idx = off + i;
      if (idx < len) block[i] = data[idx];
      else if (idx == len) block[i] = 0x80;
      else if (idx >= total - 8) block[i] = (uint8_t)((uint64_t)len * 8 >> (8 * (total - 1 - idx)));
      else block[i] = 0;
    }
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = get32(block + i * 4);
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3);
      uint32_t s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10);
      w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int i = 0; i < 64; i++) {
      uint32_t t1 = hh + (rotr(e,6)^rotr(e,11)^rotr(e,25)) + ((e&f)^(~e&g)) + K[i] + w[i];
      uint32_t t2 = (rotr(a,2)^rotr(a,13)^rotr(a,22)) + ((a&b)^(a&c)^(b&c));
      hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
  }
  for (int i = 0; i < 8; i++) put32(out + i * 4, h[i]);
}

}  // namespace dnsutil
