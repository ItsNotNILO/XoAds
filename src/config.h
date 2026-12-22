#pragma once
// Compile-time defaults. Everything user-facing can be changed at runtime
// in the web UI and is persisted in NVS (Preferences).

#define FW_VERSION "1.1.1"
#define DEVICE_HOSTNAME "xoads"             // http://xoads.local
#define SETUP_AP_SSID "XoAds-Setup"
#define SETUP_AP_PASS "xoads-setup"      // shown in README/serial; change after setup

#define DNS_PORT 53
#define MAX_PACKET 1024                     // EDNS-friendly ceiling we forward
#define PENDING_SLOTS 32                    // concurrent upstream queries (anti-flood headroom)
#define PENDING_PER_CLIENT 8                // per client (NAT households share one IP)
#define CACHE_ENTRIES 32                    // full-response LRU (see main.cpp)
#define CACHE_MAX_PACKET 320
#define PENDING_MAX_PACKET 512  // larger UDP queries get TC -> TCP path
#define UPSTREAM_RETRY_MS 900               // try secondary upstream after this
#define UPSTREAM_DEADLINE_MS 2800           // then SERVFAIL (never hang clients)
#define RATE_LIMIT_QPS 300                  // per client IP, token bucket
#define RATE_LIMIT_GLOBAL_QPS 1500          // whole-device ceiling (spoof rotation)
#define TCP_RATE_QPS 30                     // DNS-over-TCP per client
#define MAX_HTTP_BODY 8192                  // API JSON bodies; uploads stream
#define BLOCK_TTL 60
#define STATS_PERSIST_MS (60UL * 60UL * 1000UL)  // NVS wear: at most 1 write/hour
#define BLOCKLIST_MAX_DOMAINS 72000         // two A/B files + LittleFS metadata must fit 0x130000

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
