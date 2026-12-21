#pragma once
// Compile-time defaults. Everything user-facing can be changed at runtime
// in the web UI and is persisted in NVS (Preferences).

#define FW_VERSION "1.0.2"
#define DEVICE_HOSTNAME "xoads"             // http://xoads.local
#define SETUP_AP_SSID "XoAds-Setup"
#define SETUP_AP_PASS "xoads-setup"      // shown in README/serial; change after setup

#define DNS_PORT 53
#define MAX_PACKET 1024                     // EDNS-friendly ceiling we forward
#define PENDING_SLOTS 20                    // concurrent upstream queries
#define CACHE_ENTRIES 48                    // full-response LRU (see main.cpp)
#define CACHE_MAX_PACKET 384
#define PENDING_MAX_PACKET 768  // larger UDP queries get SERVFAIL (rare; TCP path handles them)
#define UPSTREAM_RETRY_MS 900               // try secondary upstream after this
#define UPSTREAM_DEADLINE_MS 2800           // then SERVFAIL (never hang clients)
#define RATE_LIMIT_QPS 300                  // per client IP, burst window 1 s
#define BLOCK_TTL 60
#define STATS_PERSIST_MS (60UL * 60UL * 1000UL)  // NVS wear: at most 1 write/hour
#define BLOCKLIST_MAX_DOMAINS 75000         // A/B files must both fit LittleFS

// Default upstreams: Quad9 (malware-filtering) + Cloudflare.
#define DEFAULT_UPSTREAM1 "9.9.9.9"
#define DEFAULT_UPSTREAM2 "1.1.1.1"
#define DEFAULT_DOH_URL "https://dns.quad9.net/dns-query"

#if defined(CONFIG_IDF_TARGET_ESP32C3) || defined(CONFIG_IDF_TARGET_ESP32C6)
#define PIN_BOOT_BUTTON 9
#define PIN_STATUS_LED 8
#define LED_ACTIVE_LOW 1
#else
#define PIN_BOOT_BUTTON 0
#define PIN_STATUS_LED 2
#define LED_ACTIVE_LOW 0
#endif
