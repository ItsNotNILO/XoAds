#include "blocklist.h"
#include <Preferences.h>
#include "config.h"
#include "dnsutil.h"

Blocklist gBlocklist;
static const char kMagic[8] = {'D', 'B', 'L', 'K', '1', 0, 0, 0};
static constexpr size_t kHeader = 16;

static uint32_t rd32le(const uint8_t* p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
static uint64_t rd64le(const uint8_t* p) {
  uint64_t v = 0;
  for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
  return v;
}

void Blocklist::bloomAdd(uint64_t h) {
  if (!bloom_) return;
  uint32_t a = (uint32_t)h, b = (uint32_t)(h >> 32) | 1;
  for (int i = 0; i < 3; i++) {
    uint32_t bit = (a + i * b) % (kBloomBytes * 8);
    bloom_[bit >> 3] |= 1 << (bit & 7);
  }
}
bool Blocklist::bloomMaybe(uint64_t h) const {
  if (!bloom_) return true;  // no filter: confirm everything in flash
  uint32_t a = (uint32_t)h, b = (uint32_t)(h >> 32) | 1;
  for (int i = 0; i < 3; i++) {
    uint32_t bit = (a + i * b) % (kBloomBytes * 8);
    if (!(bloom_[bit >> 3] & (1 << (bit & 7)))) return false;
  }
  return true;
}

bool Blocklist::validateFile(const char* path, uint32_t* countOut) {
  File f = LittleFS.open(path, "r");
  if (!f) return false;
  uint8_t hdr[kHeader];
  if (f.read(hdr, kHeader) != (int)kHeader || memcmp(hdr, kMagic, 8) != 0) { f.close(); return false; }
  uint32_t count = rd32le(hdr + 8), expectCrc = rd32le(hdr + 12);
  if (count == 0 || count > BLOCKLIST_MAX_DOMAINS) { f.close(); return false; }
  if ((uint64_t)f.size() != kHeader + (uint64_t)count * 8) { f.close(); return false; }
  uint32_t crc = 0xFFFFFFFFu;
  uint8_t buf[512];
  uint64_t prev = 0;
  for (uint32_t i = 0; i < count;) {
    int want = (int)min<uint32_t>(sizeof(buf), (count - i) * 8);
    if (f.read(buf, want) != want) { f.close(); return false; }
    crc = dnsutil::crc32(buf, want, crc);
    for (int j = 0; j < want; j += 8) {  // must be strictly sorted for binary search
      uint64_t v = rd64le(buf + j);
      if (i + j / 8 > 0 && v <= prev) { f.close(); return false; }
      prev = v;
    }
    i += want / 8;
  }
  f.close();
  if (dnsutil::crc32Finish(crc) != expectCrc) return false;
  if (countOut) *countOut = count;
  return true;
}

bool Blocklist::openActive() {
  if (file_) file_.close();
  if (!bloom_) bloom_ = (uint8_t*)calloc(1, kBloomBytes);
  if (bloom_) memset(bloom_, 0, kBloomBytes);
  count_ = 0;
  uint32_t count = 0;
  if (!validateFile(activePath_, &count)) return false;
  file_ = LittleFS.open(activePath_, "r");
  if (!file_) return false;
  count_ = count;
  for (int i = 0; i < 257; i++) bucketStart_[i] = count;
  uint8_t buf[512];
  file_.seek(kHeader);
  for (uint32_t i = 0; i < count;) {
    int want = (int)min<uint32_t>(sizeof(buf), (count - i) * 8);
    if (file_.read(buf, want) != want) {
      // Incomplete Bloom would silently un-block a subset of the list:
      // fail the whole open instead of declaring success.
      file_.close();
      count_ = 0;
      if (bloom_) memset(bloom_, 0, kBloomBytes);
      return false;
    }
    for (int j = 0; j < want; j += 8) {
      uint64_t v = rd64le(buf + j);
      bloomAdd(v);
      uint32_t b = (uint32_t)(v >> 56);
      uint32_t idx = i + j / 8;
      if (idx < bucketStart_[b]) bucketStart_[b] = idx;
    }
    i += want / 8;
  }
  // Fill empty buckets with the next bucket's start (monotonic).
  for (int b = 255; b >= 0; b--)
    if (bucketStart_[b] > bucketStart_[b + 1]) bucketStart_[b] = bucketStart_[b + 1];
  bucketStart_[256] = count;
  return true;
}

bool Blocklist::begin() {
  storageError_[0] = 0;
  if (!LittleFS.begin(false)) {
    // Mount failed. This partition holds ONLY the replaceable blocklist
    // (config/passwords live in NVS), so formatting is the recovery —
    // but say so loudly instead of silently eating the list.
    snprintf(storageError_, sizeof(storageError_),
             "LittleFS mount failed; blocklist partition formatted, "
             "re-upload blocklist.bin");
    if (!LittleFS.begin(true)) {
      snprintf(storageError_, sizeof(storageError_),
               "LittleFS unavailable; seed list only");
      return false;
    }
  }
  LittleFS.remove("/block_tmp.bin");        // legacy temp from <=1.1.0
  Preferences p;
  p.begin("xoads", true);
  char slot = p.getChar("blslot", 'a');
  p.end();
  snprintf(activePath_, sizeof(activePath_), "/block_%c.bin", slot == 'b' ? 'b' : 'a');
  if (!openActive()) {
    // Active file corrupt/missing: fall back to the other slot before
    // giving up (e.g. power cut between flip and old-slot cleanup).
    activePath_[7] = (activePath_[7] == 'a') ? 'b' : 'a';
    if (!openActive()) return false;  // seed list only; device still works
    Preferences w;
    w.begin("xoads", false);
    w.putChar("blslot", activePath_[7]);
    w.end();
  }
  // Steady state = one copy. Drop the stale slot so the next update
  // always fits next to the active list.
  LittleFS.remove(inactivePath());
  storageError_[0] = 0;
  return true;
}

bool Blocklist::activateFile(const char* path) {
  uint32_t count = 0;
  if (!validateFile(path, &count)) { LittleFS.remove(path); return false; }
  char oldPath[16];
  strncpy(oldPath, activePath_, sizeof(oldPath) - 1);
  oldPath[sizeof(oldPath) - 1] = 0;
  if (strcmp(path, oldPath) == 0) return openActive();  // already active
  if (file_) file_.close();
  strncpy(activePath_, path, sizeof(activePath_) - 1);
  activePath_[sizeof(activePath_) - 1] = 0;
  if (!openActive()) {
    // Roll back: old slot is still on disk and becomes active again.
    LittleFS.remove(path);
    strncpy(activePath_, oldPath, sizeof(activePath_) - 1);
    activePath_[sizeof(activePath_) - 1] = 0;
    openActive();
    return false;
  }
  Preferences p;
  if (!p.begin("xoads", false) || p.putChar("blslot", activePath_[7]) != 1) {
    // Could not persist the flip: roll back so RAM and flash agree.
    p.end();
    LittleFS.remove(path);
    strncpy(activePath_, oldPath, sizeof(activePath_) - 1);
    activePath_[sizeof(activePath_) - 1] = 0;
    openActive();
    snprintf(storageError_, sizeof(storageError_),
             "NVS write failed; previous blocklist kept");
    return false;
  }
  p.putUInt("blcount", count);
  p.putULong("blupdated", (unsigned long)time(nullptr));
  p.end();
  LittleFS.remove(oldPath);  // free the slot for the next update
  storageError_[0] = 0;
  return true;
}

bool Blocklist::containsHash(uint64_t h) {
  if (!count_ || !file_ || !bloomMaybe(h)) return false;
  uint32_t b = (uint32_t)(h >> 56);
  uint32_t lo = bucketStart_[b], hi = bucketStart_[b + 1];
  uint8_t buf[8];
  while (lo < hi) {
    uint32_t mid = lo + (hi - lo) / 2;
    file_.seek(kHeader + (size_t)mid * 8);
    if (file_.read(buf, 8) != 8) return false;
    uint64_t v = rd64le(buf);
    if (v == h) return true;
    if (v < h) lo = mid + 1; else hi = mid;
  }
  return false;
}

bool Blocklist::containsDomain(const char* domain) {
  // Check the domain and every parent suffix: a list entry for
  // "doubleclick.net" must block "ad.doubleclick.net".
  const char* p = domain;
  while (true) {
    if (containsHash(dnsutil::fnv1a64(p))) return true;
    const char* dot = strchr(p, '.');
    if (!dot || !strchr(dot + 1, '.')) return false;  // stop before bare TLD
    p = dot + 1;
  }
}
