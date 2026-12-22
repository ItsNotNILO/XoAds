#pragma once
#include <Arduino.h>
#include <LittleFS.h>

// Blocklist storage format (produced by tools/build_blocklist.py):
//   header 16 bytes: magic "DBLK1\0\0\0", u32le count, u32le crc32(payload)
//   payload: count * u64le FNV-1a hashes of normalized domains, sorted.
// Lookup: 32 KB Bloom filter in RAM (3 hashes; at 69k domains ~16% of
// clean suffixes false-positive into a flash binary search — measured
// math; the old 16 KB/4-hash filter was saturated at ~60%, and 48 KB
// overflowed classic ESP32 DRAM). Bloom hits are
// confirmed by binary search in the file, so false positives never
// block a clean domain.
// Updates are A/B with a two-copy ceiling: the new list is written into
// the INACTIVE slot (never a third temp file — active+inactive+temp
// overflowed the 1.25 MB LittleFS partition and the 3rd update failed),
// validated (magic + CRC + sort order), and only then does the active
// pointer flip; the old slot is deleted after the flip. A power cut
// mid-download leaves the active list untouched; a cut after the flip
// boots the new list. Steady state keeps exactly one copy, so updates
// always have room for the next file.
class Blocklist {
 public:
  bool begin();                       // mount LittleFS, open active file, build Bloom
  const char* storageError() const { return storageError_; }
  uint32_t count() const { return count_; }
  bool containsDomain(const char* domain);  // suffix semantics (see dnsutil)
  bool containsHash(uint64_t h);
  // Path of the inactive slot: downloads/uploads write here directly.
  const char* inactivePath() const {
    return activePath_[7] == 'a' ? "/block_b.bin" : "/block_a.bin";
  }
  // Validate the inactive-slot file; on success flip to it and delete the
  // old slot. On failure the active list is untouched.
  bool activateFile(const char* path);
  static bool validateFile(const char* path, uint32_t* countOut);
  const char* activePath() const { return activePath_; }

 private:
  void bloomAdd(uint64_t h);
  bool bloomMaybe(uint64_t h) const;
  bool openActive();
  File file_;
  uint32_t count_ = 0;
  char activePath_[16] = "/block_a.bin";
  static constexpr size_t kBloomBytes = 32 * 1024;
  uint8_t* bloom_ = nullptr;  // heap: classic DRAM segment is tight
  // Bucket index by top hash byte: first entry index per bucket, so a
  // Bloom false-positive searches ~count/256 entries (~8 flash reads)
  // instead of the whole file (~17).
  uint32_t bucketStart_[257] = {};
  char storageError_[96] = "";
};

extern Blocklist gBlocklist;
