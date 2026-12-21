#pragma once
#include <Arduino.h>
#include <LittleFS.h>

// Blocklist storage format (produced by tools/build_blocklist.py):
//   header 16 bytes: magic "DBLK1\0\0\0", u32le count, u32le crc32(payload)
//   payload: count * u64le FNV-1a hashes of normalized domains, sorted.
// Lookup: 16 KB Bloom filter in RAM rejects ~99% of clean domains without
// touching flash; Bloom hits are confirmed by binary search in the file,
// so false positives never block a clean domain.
// Updates are A/B: the new file is fully downloaded + CRC-checked before
// the active pointer flips, so a power cut mid-update keeps the old list.
class Blocklist {
 public:
  bool begin();                       // mount LittleFS, open active file, build Bloom
  uint32_t count() const { return count_; }
  bool containsDomain(const char* domain);  // suffix semantics (see dnsutil)
  bool containsHash(uint64_t h);
  // Validate a downloaded file; on success make it the active list.
  bool activateFile(const char* tmpPath);
  static bool validateFile(const char* path, uint32_t* countOut);
  const char* activePath() const { return activePath_; }

 private:
  void bloomAdd(uint64_t h);
  bool bloomMaybe(uint64_t h) const;
  bool openActive();
  File file_;
  uint32_t count_ = 0;
  char activePath_[16] = "/block_a.bin";
  static constexpr size_t kBloomBytes = 16 * 1024;
  uint8_t bloom_[kBloomBytes] = {0};
};

extern Blocklist gBlocklist;
