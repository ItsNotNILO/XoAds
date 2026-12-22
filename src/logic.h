#pragma once
// Pure, host-testable v1.1 logic: categories, anti-rebinding, version
// comparison and backup-field validation. No Arduino dependency.
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cstdlib>
#include "dnsutil.h"

namespace xoads {

// Category bitmask persisted in NVS. All categories default OFF.
enum Category : uint8_t {
  CAT_ADULT = 1 << 0,
  CAT_GAMBLING = 1 << 1,
  CAT_SOCIAL = 1 << 2,
  CAT_STREAMING = 1 << 3,
  CAT_GAMES = 1 << 4,
  CAT_MALWARE = 1 << 5,
};

// Curated, compact domain sets (suffix semantics: entry blocks subdomains).
// These are the best-known domains per category, hand-curated from public
// category-list concepts (OISD / Hagezi / StevenBlack). They deliberately
// do NOT claim total coverage: a full adult list alone has tens of
// thousands of domains and cannot fit an ESP32 app slot. Space-separated
// blobs keep flash use low (no pointer table per domain).
static const char kCatAdult[] =
  "pornhub.com pornhub.net xvideos.com xvideos2.com xnxx.com xhamster.com "
  "redtube.com youporn.com tube8.com spankbang.com eporner.com thumbzilla.com "
  "beeg.com porntrex.com tnaflix.com drtuber.com hclips.com fuq.com "
  "porn.com sex.com xxx.com cam4.com chaturbate.com livejasmin.com "
  "bongacams.com stripchat.com myfreecams.com camsoda.com flirt4free.com "
  "onlyfans.com fansly.com manyvids.com clips4sale.com brazzers.com "
  "bangbros.com realitykings.com naughtyamerica.com digitalplayground.com "
  "mofos.com twistys.com adulttime.com pornpros.com nubiles.net "
  "evilangel.com kink.com adultempire.com pornhublive.com xhamsterlive.com "
  "camster.com streamate.com imlive.com jerkmate.com liveprivates.com "
  "private.com dorcel.com marc-dorcel.com penthouse.com playboy.com "
  "hustler.com avn.com xbiz.com pornhubpremium.com brazzersnetwork.com "
  "teamskeet.com bang.com pornmd.com porndig.com pornhat.com "
  "porn300.com porn555.com porn7.com pornobae.com pornheed.com "
  "pornrabbit.com pornsos.com pornve.com pornve.net pornvideo.com "
  "pornxs.com pornz.com pornzog.com sexuria.com sexvid.xxx "
  "sexvideos.com sextube.com sexytube.com slutload.com smutty.com "
  "sxyprn.com theporndude.com tiava.com titsintops.com tubeadult.com "
  "tubegalore.com tubepornclassic.com tubexclips.com veporns.com "
  "videarn.com voyeurhit.com watchmygf.me xerotica.com xozilla.com "
  "xxxbunker.com xxxfiles.com xxxfree.com xxxmatch.com xxxmovies.com "
  "xxxpicz.com xxxstreams.com xxxvideos.com yaporn.com yespornplease.com "
  "youporngay.com zbporn.com brazzersexxtra.com pornktube.com "
  "pornky.com pornl.com pornlib.com pornmate.com pornmz.com "
  "pornoboob.com pornobunker.com pornoflix.com pornolab.net pornolenta.com "
  "pornoman.com pornomanija.com pornomassage.com pornomatic.com pornomax.com "
  "pornome.com pornomex.com pornomir.com pornomix.com pornomob.com "
  "redwap.me redwap.net redwap2.com sexdate.com sexdates.com "
  "sexdating.com sexfinder.com sexfling.com sexgalaxy.com sexgames.com "
  "sexglobe.com sexhub.com sexlog.com";
static const char kCatGambling[] =
  "bet365.com bet365.bet.br betano.com betano.bet.br betsson.com "
  "betway.com betfair.com betfair.com.br sportingbet.com sportingbet.bet.br "
  "1xbet.com 1xbet.bet.br parimatch.com parimatch.bet.br stake.com "
  "stake.bet.br blaze.com blaze.bet.br pixbet.com pixbet.bet.br "
  "betnacional.com betnacional.bet.br estrelabet.com estrelabet.bet.br "
  "superbet.com superbet.bet.br betboom.com betboom.bet.br kto.com "
  "kto.bet.br novibet.com novibet.bet.br betfair.bet.br galera.bet "
  "galera.bet.br f12.bet f12.bet.br goldebet.com goldebet.bet.br "
  "lampionsbet.com lampionsbet.bet.br mcassino.com mcassino.bet.br "
  "apostaganha.com apostaganha.bet.br betvip.com betvip.bet.br "
  "brazino777.com brazino777.bet.br 7games.bet 7games.bet.br "
  "cassino.bet.br cassino.com betmgm.com betmgm.bet.br betsson.bet.br "
  "betwarrior.com betwarrior.bet.br bodog.com bodog.net bodog.com.br "
  "888casino.com 888poker.com 888sport.com pokerstars.com pokerstars.com.br "
  "partypoker.com ggpoker.com bwin.com unibet.com williamhill.com "
  "ladbrokes.com coral.co.uk paddypower.com skybet.com draftkings.com "
  "fanduel.com caesars.com betrivers.com pointsbet.com barstoolsportsbook.com "
  "betonline.ag bovada.lv mybookie.ag sportsbetting.ag betus.com.pa "
  "intertops.eu pinnacle.com marathonbet.com fonbet.com leon.bet "
  "mostbet.com melbet.com 22bet.com 20bet.com vave.com "
  "bc.game bcgame.com rollbit.com duelbits.com gamdom.com "
  "roobet.com shuffle.com stake.us primedice.com bitsler.com";
static const char kCatSocial[] =
  "facebook.com facebook.net fbcdn.net fb.com instagram.com "
  "cdninstagram.com twitter.com x.com twimg.com tiktok.com "
  "tiktokcdn.com tiktokv.com snapchat.com sc-cdn.net linkedin.com "
  "licdn.com pinterest.com pinimg.com reddit.com redditmedia.com "
  "redd.it discord.com discordapp.com discord.gg telegram.org "
  "t.me whatsapp.com whatsapp.net threads.net meta.com "
  "messenger.com vk.com ok.ru weibo.com douyin.com "
  "kuaishou.com bilibili.com tumblr.com flickr.com mastodon.social "
  "bsky.app blueskyweb.xyz bere.al truthsocial.com gab.com "
  "parler.com gettr.com rumble.com odysee.com bitchute.com";
static const char kCatStreaming[] =
  "youtube.com youtu.be ytimg.com googlevideo.com netflix.com "
  "nflxvideo.net nflximg.net disneyplus.com disney-plus.net dssott.com "
  "primevideo.com amazonvideo.com max.com hbomax.com hbo.com "
  "hulu.com paramountplus.com peacocktv.com apple-tv.com "
  "tv.apple.com twitch.tv twitchcdn.net justin.tv vimeo.com "
  "dailymotion.com globoplay.globo.com globo.com player.globo.com "
  "telecine.com.br starplus.com espn.com espn.com.br dazn.com "
  "crunchyroll.com funimation.com spotify.com scdn.co deezer.com "
  "tidal.com soundcloud.com music.youtube.com pandora.com iheart.com "
  "tunein.com pluto.tv tubitv.com plex.tv jellyfin.org";
static const char kCatGames[] =
  "roblox.com rbxcdn.com epicgames.com fortnite.com unrealengine.com "
  "steampowered.com steamcommunity.com steamstatic.com store.steampowered.com "
  "ea.com origin.com ubisoft.com ubi.com riotgames.com "
  "leagueoflegends.com valorant.com blizzard.com battle.net activision.com "
  "callofduty.com minecraft.net mojang.com xbox.com xboxlive.com "
  "playstation.com playstation.net nintendo.com nintendo.net epicgames.dev "
  "gog.com humblebundle.com itch.io kongregate.com miniclip.com "
  "poki.com crazygames.com y8.com friv.com armor-games.com "
  "newgrounds.com addictinggames.com gameflare.com kizi.com silvergames.com "
  "playhop.com gamedistribution.com gamepix.com gameloft.com supercell.com "
  "king.com zynga.com nianticlabs.com pokemongolive.com garena.com "
  "freefiremobile.com pubgmobile.com pubg.com krafton.com tencentgames.com "
  "mihoyo.com hoyoverse.com genshin.hoyoverse.com";
// Extra malware/phishing: cryptominers, IP loggers and link-obfuscators.
// Deliberately NO whole-TLD entries (blocking ".zip"/".tk" breaks legitimate
// sites) and NO security-research services (VirusTotal, urlscan, abuse.ch
// & friends are tools, not threats).
static const char kCatMalware[] =
  "coinhive.com coinimp.com cryptoloot.pro minero.cc webmine.cz "
  "authedmine.com minemytraffic.com coinpot.co eobot.com freebitco.in "
  "grabify.link iplogger.org iplogger.com 2no.co iplogger.ru "
  "blasze.com blasze.tk blasze.ml checkshorturl.com unshorten.it "
  "getlinkinfo.com wheregoes.com urlex.org";

inline bool blobMatch(const char* blob, const char* domain) {
  size_t dl = strlen(domain);
  const char* p = blob;
  while (*p) {
    while (*p == ' ') p++;
    if (!*p) break;
    const char* start = p;
    while (*p && *p != ' ') p++;
    size_t len = (size_t)(p - start);
    if (len && dl >= len && strncmp(domain + dl - len, start, len) == 0 &&
        (dl == len || domain[dl - len - 1] == '.'))
      return true;
  }
  return false;
}
inline bool categoryMatch(const char* domain, uint8_t mask) {
  if (!mask || !domain) return false;
  if ((mask & CAT_ADULT) && blobMatch(kCatAdult, domain)) return true;
  if ((mask & CAT_GAMBLING) && blobMatch(kCatGambling, domain)) return true;
  if ((mask & CAT_SOCIAL) && blobMatch(kCatSocial, domain)) return true;
  if ((mask & CAT_STREAMING) && blobMatch(kCatStreaming, domain)) return true;
  if ((mask & CAT_GAMES) && blobMatch(kCatGames, domain)) return true;
  if ((mask & CAT_MALWARE) && blobMatch(kCatMalware, domain)) return true;
  return false;
}
inline int categoryCount(uint8_t bit) {
  const char* blob = bit == CAT_ADULT ? kCatAdult :
                     bit == CAT_GAMBLING ? kCatGambling :
                     bit == CAT_SOCIAL ? kCatSocial :
                     bit == CAT_STREAMING ? kCatStreaming :
                     bit == CAT_GAMES ? kCatGames :
                     bit == CAT_MALWARE ? kCatMalware : "";
  int n = 0;
  for (const char* p = blob; *p; p++)
    if (*p != ' ' && (p == blob || p[-1] == ' ')) n++;
  return n;
}

// --- anti DNS-rebinding -------------------------------------------------
// "Private" here means: not a legitimate public unicast answer for a
// public name. Includes reserved/documentation/multicast/benchmarking
// ranges an attacker could otherwise smuggle past the check.
inline bool isPrivateIPv4(const uint8_t ip[4]) {
  if (ip[0] == 0 || ip[0] == 10 || ip[0] == 127) return true;
  if (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) return true;
  if (ip[0] == 192 && ip[1] == 168) return true;
  if (ip[0] == 169 && ip[1] == 254) return true;              // link-local
  if (ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127) return true;  // CGNAT
  if (ip[0] == 192 && ip[1] == 0 && ip[2] == 0) return true;  // 192.0.0.0/24
  if (ip[0] == 192 && ip[1] == 0 && ip[2] == 2) return true;  // TEST-NET-1
  if (ip[0] == 198 && ip[1] == 51 && ip[2] == 100) return true;  // TEST-NET-2
  if (ip[0] == 203 && ip[1] == 0 && ip[2] == 113) return true;   // TEST-NET-3
  if (ip[0] == 198 && (ip[1] & 0xFE) == 18) return true;     // benchmarking
  if (ip[0] >= 224) return true;                              // multicast/reserved
  return false;
}
inline bool isPrivateIPv6(const uint8_t ip[16]) {
  bool loopback = true, unspecified = true;
  for (int i = 0; i < 16; i++) {
    if (ip[i] != (i == 15 ? 1 : 0)) loopback = false;
    if (ip[i] != 0) unspecified = false;
  }
  if (loopback || unspecified) return true;
  if ((ip[0] & 0xFE) == 0xFC) return true;                    // fc00::/7 ULA
  if (ip[0] == 0xFE && (ip[1] & 0xC0) == 0x80) return true;  // fe80::/10
  if ((ip[0] & 0xFF) == 0xFF) return true;                    // multicast
  if (ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0D && ip[3] == 0xB8)
    return true;                                              // documentation
  if (ip[0] == 0xFE && (ip[1] & 0xC0) == 0xC0) return true;  // site-local (dep.)
  // IPv4-mapped ::ffff:a.b.c.d and NAT64 64:ff9b::/96 embed an IPv4.
  bool headZero = true;
  for (int i = 0; i < 10; i++) if (ip[i] != 0) headZero = false;
  if (headZero && ip[10] == 0xFF && ip[11] == 0xFF) return isPrivateIPv4(ip + 12);
  if (ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xFF && ip[3] == 0x9B)
    return isPrivateIPv4(ip + 12);
  // IPv4-compatible ::a.b.c.d (deprecated) embeds the IPv4 in bytes 12..15.
  bool headZero12 = true;
  for (int i = 0; i < 12; i++) if (ip[i] != 0) headZero12 = false;
  if (headZero12) return isPrivateIPv4(ip + 12);
  if (ip[0] == 0x01 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0) return true;  // 100::/64 discard
  // 6to4 2002::/16 embeds the IPv4 in bytes 2..5.
  if (ip[0] == 0x20 && ip[1] == 0x02) return isPrivateIPv4(ip + 2);
  // Teredo 2001:0000::/32: server IPv4 in bytes 4..7.
  if (ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0 && ip[3] == 0)
    return isPrivateIPv4(ip + 4);
  return false;
}

// Walk every RR in a response. Returns false on ANY structural problem
// (counts not matching the bytes, rdlen overrun, bad names, ...): callers
// fail closed instead of inspecting a prefix and waving the rest through.
// `visit(type, rdata, rdlen, pkt, rdataOffset, ctx)` returns false to stop
// early with *stopped set. OPT (41) records are validated but not visited.
typedef bool (*RrVisitor)(uint16_t type, const uint8_t* rd, uint16_t rdlen,
                          const uint8_t* pkt, size_t pktLen, size_t rdOff,
                          void* ctx);
inline bool walkResponseRRs(const uint8_t* pkt, size_t len, RrVisitor visit,
                            void* ctx, bool* stopped) {
  using namespace dnsutil;
  if (stopped) *stopped = false;
  if (len < 12) return false;
  size_t pos = 12;
  uint32_t qd = get16(pkt + 4);
  for (uint32_t i = 0; i < qd; i++) {
    int n = skipName(pkt, len, pos);
    if (n < 0 || (size_t)n + 4 > len) return false;
    pos = (size_t)n + 4;
  }
  uint32_t total = (uint32_t)get16(pkt + 6) + get16(pkt + 8) + get16(pkt + 10);
  for (uint32_t i = 0; i < total; i++) {
    int n = skipName(pkt, len, pos);
    if (n < 0 || (size_t)n + 10 > len) return false;
    pos = (size_t)n;
    uint16_t type = get16(pkt + pos), rdlen = get16(pkt + pos + 8);
    if (pos + 10 + rdlen > len) return false;
    if (type != 41 && visit &&
        !visit(type, pkt + pos + 10, rdlen, pkt, len, pos + 10, ctx)) {
      if (stopped) *stopped = true;
      return true;
    }
    pos += 10 + rdlen;
  }
  return pos == len;  // trailing garbage is malformed, fail closed
}
struct PrivateScan { bool found; };
inline bool privateVisitor(uint16_t type, const uint8_t* rd, uint16_t rdlen,
                           const uint8_t* pkt, size_t len, size_t rdOff,
                           void* ctx) {
  PrivateScan* scan = (PrivateScan*)ctx;
  if (type == 1) {  // A
    if (rdlen != 4) { scan->found = true; return false; }
    if (isPrivateIPv4(rd)) { scan->found = true; return false; }
  } else if (type == 28) {  // AAAA
    if (rdlen != 16) { scan->found = true; return false; }
    if (isPrivateIPv6(rd)) { scan->found = true; return false; }
  } else if (type == 64 || type == 65) {  // SVCB / HTTPS
    // SvcParams ipv4hint (4) / ipv6hint (6) can smuggle a private
    // address past an A/AAAA-only check; AliasMode target is checked
    // by the cloaking visitor. Malformed params fail closed.
    if (rdlen < 3) { scan->found = true; return false; }
    char target[256];
    int end = dnsutil::parseName(pkt, len, rdOff + 2, target, sizeof(target));
    if (end < 0 || (size_t)end > rdOff + rdlen) { scan->found = true; return false; }
    size_t pos = (size_t)end, limit = rdOff + rdlen;
    uint16_t lastKey = 0;
    bool first = true;
    while (pos < limit) {
      if (pos + 4 > limit) { scan->found = true; return false; }
      uint16_t key = dnsutil::get16(pkt + pos);
      uint16_t vlen = dnsutil::get16(pkt + pos + 2);
      pos += 4;
      if (pos + vlen > limit) { scan->found = true; return false; }
      if (!first && key <= lastKey) { scan->found = true; return false; }
      first = false; lastKey = key;
      if (key == 4) {
        if (vlen == 0 || vlen % 4) { scan->found = true; return false; }
        for (size_t i = 0; i < vlen; i += 4)
          if (isPrivateIPv4(pkt + pos + i)) { scan->found = true; return false; }
      } else if (key == 6) {
        if (vlen == 0 || vlen % 16) { scan->found = true; return false; }
        for (size_t i = 0; i < vlen; i += 16)
          if (isPrivateIPv6(pkt + pos + i)) { scan->found = true; return false; }
      }
      pos += vlen;
    }
  }
  return true;
}
// True if any A/AAAA/SVCB-hint answer points at a private address, or the
// packet is structurally malformed (fail closed).
inline bool answerHasPrivateAddress(const uint8_t* pkt, size_t len) {
  PrivateScan scan{false};
  if (!walkResponseRRs(pkt, len, privateVisitor, &scan, nullptr)) return true;
  return scan.found;
}
// Alias targets (CNAME / SVCB AliasMode+ServiceMode target) handed to a
// predicate; true if the predicate flags any, or packet is malformed.
struct AliasScan {
  bool (*flag)(const char* target, void* ctx);
  void* ctx;
  bool found;
};
inline bool aliasVisitor(uint16_t type, const uint8_t* rd, uint16_t rdlen,
                         const uint8_t* pkt, size_t len, size_t rdOff,
                         void* vctx) {
  (void)rd;
  AliasScan* scan = (AliasScan*)vctx;
  char target[256];
  if (type == 5) {  // CNAME
    if (dnsutil::parseName(pkt, len, rdOff, target, sizeof(target)) < 0) {
      scan->found = true; return false;
    }
    if (scan->flag(target, scan->ctx)) { scan->found = true; return false; }
  } else if (type == 64 || type == 65) {  // SVCB / HTTPS target name
    if (rdlen < 3 ||
        dnsutil::parseName(pkt, len, rdOff + 2, target, sizeof(target)) < 0) {
      scan->found = true; return false;
    }
    if (target[0] && scan->flag(target, scan->ctx)) {
      scan->found = true; return false;
    }
  }
  return true;
}
inline bool answerHasFlaggedAlias(const uint8_t* pkt, size_t len,
                                  bool (*flag)(const char*, void*), void* ctx) {
  AliasScan scan{flag, ctx, false};
  if (!walkResponseRRs(pkt, len, aliasVisitor, &scan, nullptr)) return true;
  return scan.found;
}
// Structural sanity for an upstream response before it is relayed/cached.
inline bool validResponsePacket(const uint8_t* pkt, size_t len) {
  if (len < 12) return false;
  uint16_t flags = dnsutil::get16(pkt + 2);
  if (!(flags & 0x8000)) return false;              // QR
  if (flags & 0x7800) return false;                 // opcode must be 0
  return walkResponseRRs(pkt, len, nullptr, nullptr, nullptr);
}

// --- version comparison ("v1.2.3" / "1.2") -------------------------------
inline bool parseVersion(const char* s, int out[3]) {
  // Strict x.y.z (optional v prefix): an unreadable version must never
  // compare as "equal" (OTA anti-downgrade relies on this).
  if (!s) return false;
  if (*s == 'v' || *s == 'V') s++;
  out[0] = out[1] = out[2] = 0;
  for (int part = 0; part < 3; part++) {
    if (*s < '0' || *s > '9') return false;
    long v = strtol(s, (char**)&s, 10);
    if (v > 9999) return false;
    out[part] = (int)v;
    if (part < 2) {
      if (*s != '.') return false;
      s++;
    }
  }
  return *s == 0;
}
inline int compareVersion(const char* a, const char* b) {
  int va[3], vb[3];
  if (!parseVersion(a, va) || !parseVersion(b, vb)) return 0;
  for (int i = 0; i < 3; i++)
    if (va[i] != vb[i]) return va[i] > vb[i] ? 1 : -1;
  return 0;
}

// --- backup field validation ---------------------------------------------
inline bool validIPv4(const char* s) {
  if (!s || !*s) return false;
  int parts = 0;
  const char* p = s;
  while (true) {
    if (*p < '0' || *p > '9') return false;
    long v = strtol(p, (char**)&p, 10);
    if (v > 255) return false;
    parts++;
    if (*p == '.') { p++; continue; }
    return *p == 0 && parts == 4;
  }
}
inline bool parseIPv4(const char* s, uint8_t ip[4]) {
  if (!s || !*s) return false;
  int parts = 0;
  const char* p = s;
  while (true) {
    if (*p < '0' || *p > '9') return false;
    if (p[0] == '0' && p[1] >= '0' && p[1] <= '9') return false;  // no octal games
    long v = strtol(p, (char**)&p, 10);
    if (v > 255) return false;
    ip[parts++] = (uint8_t)v;
    if (*p == '.') { p++; if (parts == 4) return false; continue; }
    return *p == 0 && parts == 4;
  }
}
// Upstream must be a public unicast resolver address: never loopback,
// private, CGNAT, multicast, 0.0.0.0 or broadcast (self-loop / SSRF-ish
// misconfiguration). The caller also rejects the device's own IP.
inline bool validUpstreamIPv4(const char* s) {
  uint8_t ip[4];
  return parseIPv4(s, ip) && !isPrivateIPv4(ip);
}
inline bool validNetmask(const char* s) {
  uint8_t ip[4];
  if (!parseIPv4(s, ip)) return false;
  uint32_t m = (uint32_t(ip[0]) << 24) | (uint32_t(ip[1]) << 16) |
               (uint32_t(ip[2]) << 8) | ip[3];
  if (m == 0 || m == 0xFFFFFFFFu) return false;
  uint32_t inv = ~m;
  return (inv & (inv + 1)) == 0;  // contiguous ones then zeros
}
// HTTPS URL for DoH/blocklist fetches. Anti-SSRF: no userinfo, no
// controls/CR-LF (header injection), no private/loopback IP host, host
// must be a real domain or a public IP, port if present must be sane.
// Redirects are re-validated by the caller (no auto-follow to http).
inline bool validHttpsUrl(const char* s) {
  if (!s || strlen(s) > 255) return false;
  if (strncmp(s, "https://", 8) != 0) return false;
  for (const char* p = s; *p; p++) {
    unsigned char c = (unsigned char)*p;
    if (c <= 0x20 || c == 0x7F || c == '"' || c == '\'' || c == '<' ||
        c == '>' || c == '\\' || c == '`' || c == '^' || c == '{' ||
        c == '}' || c == '|' || c == '#')
      return false;
  }
  const char* host = s + 8;
  const char* slash = strchr(host, '/');
  const char* qmark = strchr(host, '?');
  const char* hostEnd = slash ? slash : (qmark ? qmark : host + strlen(host));
  if (hostEnd == host) return false;
  // userinfo ("https://user@host/") would leak credentials into status
  // and backups and confuse host parsing: refuse outright.
  for (const char* p = host; p < hostEnd; p++) if (*p == '@') return false;
  char hostBuf[256];
  size_t hostLen = (size_t)(hostEnd - host);
  if (hostLen >= sizeof(hostBuf)) return false;
  memcpy(hostBuf, host, hostLen); hostBuf[hostLen] = 0;
  char* colon = strchr(hostBuf, ':');
  if (colon) {
    *colon = 0;
    const char* port = colon + 1;
    if (!*port) return false;
    long v = strtol(port, (char**)&port, 10);
    if (*port || v < 1 || v > 65535) return false;
  }
  uint8_t ip[4];
  if (parseIPv4(hostBuf, ip)) return !isPrivateIPv4(ip);
  char norm[256];
  return dnsutil::normalizeDomain(hostBuf, norm, sizeof(norm));
}
// Manual allow/block lists. Canonical form is comma-separated normalized
// domains. Semicolons/newlines typed by the owner are normalized to commas
// here (previously a ";" list was accepted but never matched anything).
// Returns false on any token that is not a plausible domain.
inline bool normalizeDomainList(const char* in, char* out, size_t outSize) {
  if (!in || !out || outSize < 2) return false;
  if (strlen(in) >= 512) return false;
  out[0] = 0;
  size_t outLen = 0;
  const char* p = in;
  while (true) {
    while (*p == ' ' || *p == '\t' || *p == ',' || *p == ';' ||
           *p == '\r' || *p == '\n') p++;
    if (!*p) break;
    const char* start = p;
    while (*p && *p != ',' && *p != ';' && *p != '\r' && *p != '\n') p++;
    char tok[300];
    size_t tl = (size_t)(p - start);
    if (tl >= sizeof(tok)) return false;
    memcpy(tok, start, tl); tok[tl] = 0;
    char norm[256];
    if (!dnsutil::normalizeDomain(tok, norm, sizeof(norm))) return false;
    size_t nl = strlen(norm);
    if (outLen + nl + 2 > outSize) return false;
    if (outLen) out[outLen++] = ',';
    memcpy(out + outLen, norm, nl); outLen += nl; out[outLen] = 0;
  }
  return true;
}
inline bool validDomainList(const char* s) {
  char buf[512];
  return normalizeDomainList(s, buf, sizeof(buf));
}

// --- SafeSearch / YouTube Restricted -------------------------------------
// Only the actual search/video hosts are rewritten (Pi-hole style). The
// v1.1.0 suffix match rewrote ANY google.com/youtube.com subdomain, so
// enabling Adult broke mail.google.com / drive.google.com, and the target
// hosts redirected to themselves.
inline bool isGoogleSearchHost(const char* q) {
  // [www.]google.<ccTLD|com|com.xx|co.xx> and nothing else.
  const char* p = q;
  if (strncmp(p, "www.", 4) == 0) p += 4;
  if (strncmp(p, "google.", 7) != 0) return false;
  const char* suf = p + 7;
  if (!*suf || strchr(suf, '.') == suf) return false;
  // suffix labels: 1 label of 2-3 letters, or com/co/net/org + 2 letters.
  const char* dot = strchr(suf, '.');
  auto alpha = [](const char* a, size_t n) {
    for (size_t i = 0; i < n; i++) if (a[i] < 'a' || a[i] > 'z') return false;
    return n > 0;
  };
  if (!dot) { size_t n = strlen(suf); return (n == 2 || n == 3) && alpha(suf, n); }
  size_t first = (size_t)(dot - suf), second = strlen(dot + 1);
  if (strchr(dot + 1, '.')) return false;
  bool known = (first == 3 && (strncmp(suf, "com", 3) == 0 ||
                               strncmp(suf, "net", 3) == 0 ||
                               strncmp(suf, "org", 3) == 0)) ||
               (first == 2 && strncmp(suf, "co", 2) == 0);
  return known && second == 2 && alpha(dot + 1, 2);
}
inline const char* safeSearchTarget(const char* qname) {
  if (!qname) return nullptr;
  if (strcmp(qname, "forcesafesearch.google.com") == 0 ||
      strcmp(qname, "restrict.youtube.com") == 0 ||
      strcmp(qname, "strict.bing.com") == 0)
    return nullptr;  // never rewrite the target onto itself
  if (isGoogleSearchHost(qname)) return "forcesafesearch.google.com";
  // Google search-adjacent hosts that also serve adult-capable search.
  static const char* kGoogleExtra[] = {
      "images.google.com", "scholar.google.com", "news.google.com",
      "video.google.com", "www.googlevideo.com"};
  for (const char* h : kGoogleExtra)
    if (strcmp(qname, h) == 0) return "forcesafesearch.google.com";
  if (strcmp(qname, "bing.com") == 0 || strcmp(qname, "www.bing.com") == 0 ||
      strcmp(qname, "cn.bing.com") == 0)
    return "strict.bing.com";
  if (strcmp(qname, "youtube.com") == 0 || strcmp(qname, "www.youtube.com") == 0 ||
      strcmp(qname, "m.youtube.com") == 0 ||
      strcmp(qname, "music.youtube.com") == 0 ||
      strcmp(qname, "tv.youtube.com") == 0 ||
      strcmp(qname, "gaming.youtube.com") == 0 ||
      strcmp(qname, "youtube-nocookie.com") == 0 ||
      strcmp(qname, "www.youtube-nocookie.com") == 0)
    return "restrict.youtube.com";
  // DuckDuckGo / Brave / Yandex safe modes live on dedicated hosts;
  // rewriting the main host to them forces safe results.
  if (strcmp(qname, "duckduckgo.com") == 0 ||
      strcmp(qname, "html.duckduckgo.com") == 0 ||
      strcmp(qname, "lite.duckduckgo.com") == 0)
    return "safe.duckduckgo.com";
  if (strcmp(qname, "search.brave.com") == 0) return "safesearch.brave.com";
  // Yandex has no CNAME safe host; documented residual.
  return nullptr;
}

// --- upstream response binding --------------------------------------------
// A response is only accepted for the query it answers: QR set, same ID,
// same single question (name/type/class). Stops LAN cache-poisoning with
// spoofed answers that merely guess the upstream ID.
inline bool responseMatchesQuery(const uint8_t* pkt, size_t len, uint16_t id,
                                 const char* qname, uint16_t qtype,
                                 uint16_t qclass) {
  using namespace dnsutil;
  if (len < 12 || get16(pkt) != id) return false;
  if (!(get16(pkt + 2) & 0x8000)) return false;       // QR: must be response
  if (get16(pkt + 4) != 1) return false;              // exactly one question
  char name[256];
  int end = parseName(pkt, len, 12, name, sizeof(name));
  if (end < 0 || (size_t)end + 4 > len) return false;
  return strcmp(name, qname) == 0 && get16(pkt + end) == qtype &&
         get16(pkt + end + 2) == qclass;
}

// Binary-safe scan for the OTA version marker. strstr() stops at the
// first NUL byte, which in a firmware image practically always precedes
// the marker — genuine OTA images were refused. Returns true and fills
// out ("x.y.z") when a complete marker is present in [buf, buf+len).
inline bool scanFwVersionMarker(const uint8_t* buf, size_t len, char* out,
                                size_t outSize) {
  static const char kMark[] = "XOADS_FW_VERSION=";
  const size_t mlen = sizeof(kMark) - 1;
  if (!buf || !out || outSize < 6 || len < mlen + 6) return false;
  for (size_t i = 0; i + mlen < len; i++) {
    if (buf[i] != 'X' || memcmp(buf + i, kMark, mlen) != 0) continue;
    size_t v = i + mlen, n = 0;
    while (v + n < len && buf[v + n] != ';' && n + 1 < outSize) {
      char c = (char)buf[v + n];
      if (!((c >= '0' && c <= '9') || c == '.')) break;
      out[n++] = c;
    }
    if (v + n < len && buf[v + n] == ';' && n >= 5) {
      out[n] = 0;
      int parsed[3];
      return parseVersion(out, parsed);
    }
    return false;  // marker present but incomplete/invalid in this window
  }
  return false;
}
// Bailiwick: every RR owner in an upstream answer must be the qname, a
// subdomain of it, or reachable through its CNAME chain (approximated:
// owner equals qname or ends with "."+qname, or is a CNAME target seen
// earlier). Out-of-bailiwick records are a poisoning vector.
struct BailiwickScan {
  const char* qname;
  char chain[4][128];
  int chainLen;
  bool bad;
};
inline bool bailiwickOwnerOk(const char* owner, BailiwickScan* scan) {
  size_t ol = strlen(owner), ql = strlen(scan->qname);
  if (ol == ql && strcmp(owner, scan->qname) == 0) return true;
  if (ol > ql && owner[ol - ql - 1] == '.' &&
      strcmp(owner + ol - ql, scan->qname) == 0) return true;
  for (int i = 0; i < scan->chainLen; i++) {
    size_t cl = strlen(scan->chain[i]);
    if (ol == cl && strcmp(owner, scan->chain[i]) == 0) return true;
    if (ol > cl && owner[ol - cl - 1] == '.' &&
        strcmp(owner + ol - cl, scan->chain[i]) == 0) return true;
  }
  return false;
}
inline bool answerInBailiwick(const uint8_t* pkt, size_t len,
                              const char* qname) {
  using namespace dnsutil;
  if (len < 12) return false;
  size_t pos = 12;
  uint32_t qd = get16(pkt + 4);
  for (uint32_t i = 0; i < qd; i++) {
    int n = skipName(pkt, len, pos);
    if (n < 0 || (size_t)n + 4 > len) return false;
    pos = (size_t)n + 4;
  }
  BailiwickScan scan{qname, {}, 0, false};
  uint32_t total = (uint32_t)get16(pkt + 6) + get16(pkt + 8) + get16(pkt + 10);
  uint32_t answers = get16(pkt + 6);
  for (uint32_t i = 0; i < total; i++) {
    char owner[256];
    int n = parseName(pkt, len, pos, owner, sizeof(owner));
    if (n < 0 || (size_t)n + 10 > len) return false;
    pos = (size_t)n;
    uint16_t type = get16(pkt + pos), rdlen = get16(pkt + pos + 8);
    if (pos + 10 + rdlen > len) return false;
    // Authority/additional (NS/SOA/glue/OPT) legitimately point
    // elsewhere; bailiwick is enforced on the answer section, which is
    // what clients cache and use.
    if (i < answers && type != 41 && !bailiwickOwnerOk(owner, &scan))
      return false;
    if (type == 5 && scan.chainLen < 4) {  // CNAME extends the chain
      char target[128];
      if (parseName(pkt, len, pos + 10, target, sizeof(target)) >= 0) {
        size_t tl = strlen(target);
        if (tl > 127) tl = 127;
        memcpy(scan.chain[scan.chainLen], target, tl);
        scan.chain[scan.chainLen][tl] = 0;
        scan.chainLen++;
      }
    }
    pos += 10 + rdlen;
  }
  return pos == len;
}

// --- cache policy ----------------------------------------------------------
// Seconds to cache a response, 0 = do not cache. Errors (SERVFAIL etc.)
// are never cached; NXDOMAIN/NODATA get a short negative TTL; truncated
// answers are never cached.
inline uint32_t cacheTtlSeconds(uint16_t flags, uint16_t answerCount,
                                uint32_t minTtl, uint32_t soaTtl = 0) {
  if (flags & 0x0200) return 0;                       // TC
  uint16_t rcode = flags & 0xF;
  // Negative answers honor the SOA TTL (capped), defaulting to 60 s.
  uint32_t neg = soaTtl ? (soaTtl > 3600 ? 3600 : soaTtl) : 60;
  if (rcode == 3) return neg;                         // NXDOMAIN (negative)
  if (rcode != 0) return 0;                           // SERVFAIL/REFUSED/...
  if (answerCount == 0) return neg;                   // NODATA (negative)
  if (minTtl == 0) return 0;
  return minTtl > 86400 ? 86400 : minTtl;
}

// UDP response size the client can take: 512 without EDNS, else the OPT
// record's advertised size (clamped to something sane for this device).
inline size_t clientUdpLimit(const uint8_t* q, size_t len) {
  using namespace dnsutil;
  if (len < 12) return 512;
  size_t pos = 12;
  uint16_t qd = get16(q + 4);
  for (int i = 0; i < qd; i++) {
    int n = skipName(q, len, pos);
    if (n < 0 || (size_t)n + 4 > len) return 512;
    pos = (size_t)n + 4;
  }
  uint16_t total = get16(q + 6) + get16(q + 8) + get16(q + 10);
  for (int i = 0; i < total; i++) {
    int n = skipName(q, len, pos);
    if (n < 0 || (size_t)n + 10 > len) return 512;
    pos = (size_t)n;
    uint16_t type = get16(q + pos), cls = get16(q + pos + 2);
    uint16_t rdlen = get16(q + pos + 8);
    if (type == 41) {  // OPT: class field = requestor UDP payload size
      if (cls < 512) return 512;
      return cls > 1232 ? 1232 : cls;  // anti-amplification ceiling
    }
    pos += 10 + rdlen;
    if (pos > len) return 512;
  }
  return 512;
}


// --- strict flat-JSON object parser ---------------------------------------
// Backup/config payloads are flat objects. The old substring extraction
// let a duplicated, nested or escaped key inside a shared backup win over
// the visible field (trojan backup -> attacker upstreams). This parser
// rejects duplicates, nested objects/arrays, trailing garbage, bad
// escapes and unescaped controls; unknown keys are reported to the caller
// via the field list so it can refuse them.
inline bool validUtf8(const char* s, size_t maxBytes) {
  if (!s) return false;
  size_t n = strlen(s);
  if (n > maxBytes) return false;
  for (size_t i = 0; i < n;) {
    unsigned char c = (unsigned char)s[i];
    if (c < 0x20 || c == 0x7F) return false;
    if (c < 0x80) { i++; continue; }
    int len = (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 :
              (c & 0xF8) == 0xF0 ? 4 : 0;
    if (!len || c == 0xC0 || c == 0xC1 || c > 0xF4 || i + len > n) return false;
    uint32_t cp = c & (0x7F >> len);
    for (int k = 1; k < len; k++) {
      unsigned char cc = (unsigned char)s[i + k];
      if ((cc & 0xC0) != 0x80) return false;
      cp = (cp << 6) | (cc & 0x3F);
    }
    uint32_t minCp = len == 2 ? 0x80 : len == 3 ? 0x800 : 0x10000;
    if (cp < minCp || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
      return false;
    i += len;
  }
  return true;
}
struct JsonField {
  char key[24];
  char value[640];   // unescaped string value ("" for non-strings)
  long num;
  bool boolean;
  uint8_t kind;       // 0 string, 1 number, 2 bool, 3 null
};
inline const JsonField* jsonFind(const JsonField* f, int n, const char* key) {
  for (int i = 0; i < n; i++) if (strcmp(f[i].key, key) == 0) return &f[i];
  return nullptr;
}
inline int parseFlatJson(const char* s, JsonField* fields, int maxFields) {
  if (!s) return -1;
  const char* p = s;
  auto ws = [&]() { while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++; };
  // Strings are UTF-8: SSIDs and passwords with accents (proteção123)
  // must round-trip setup -> login. Valid UTF-8 sequences pass through
  // byte-exact; invalid/overlong/surrogate/control bytes are refused.
  // \u escapes are encoded to UTF-8 (with surrogate-pair support).
  auto parseString = [&](char* out, size_t outSize) -> bool {
    if (*p != '"') return false;
    p++;
    size_t n = 0;
    auto emit = [&](unsigned char c) {
      if (n + 1 >= outSize) return false;
      out[n++] = (char)c;
      return true;
    };
    auto emitUtf8 = [&](uint32_t cp) {
      if (cp < 0x80) return emit((unsigned char)cp);
      if (cp < 0x800)
        return emit(0xC0 | (cp >> 6)) && emit(0x80 | (cp & 0x3F));
      if (cp < 0x10000)
        return emit(0xE0 | (cp >> 12)) && emit(0x80 | ((cp >> 6) & 0x3F)) &&
               emit(0x80 | (cp & 0x3F));
      return emit(0xF0 | (cp >> 18)) && emit(0x80 | ((cp >> 12) & 0x3F)) &&
             emit(0x80 | ((cp >> 6) & 0x3F)) && emit(0x80 | (cp & 0x3F));
    };
    auto hex4 = [&](const char* q, unsigned& v) {
      v = 0;
      for (int i = 0; i < 4; i++) {
        char h = q[i];
        v <<= 4;
        if (h >= '0' && h <= '9') v |= (unsigned)(h - '0');
        else if (h >= 'a' && h <= 'f') v |= (unsigned)(h - 'a' + 10);
        else if (h >= 'A' && h <= 'F') v |= (unsigned)(h - 'A' + 10);
        else return false;
      }
      return true;
    };
    while (*p && *p != '"') {
      unsigned char c = (unsigned char)*p;
      if (c < 0x20) return false;  // unescaped control
      if (c == '\\') {
        p++;
        switch (*p) {
          case '"': if (!emit('"')) return false; break;
          case '\\': if (!emit('\\')) return false; break;
          case '/': if (!emit('/')) return false; break;
          case 'b': if (!emit('\b')) return false; break;
          case 'f': if (!emit('\f')) return false; break;
          case 'n': if (!emit('\n')) return false; break;
          case 'r': if (!emit('\r')) return false; break;
          case 't': if (!emit('\t')) return false; break;
          case 'u': {
            unsigned v;
            if (!hex4(p + 1, v)) return false;
            p += 4;
            if (v >= 0xD800 && v <= 0xDBFF) {  // high surrogate
              unsigned lo;
              if (p[1] != '\\' || p[2] != 'u' || !hex4(p + 3, lo) ||
                  lo < 0xDC00 || lo > 0xDFFF)
                return false;
              p += 6;
              v = 0x10000 + ((v - 0xD800) << 10) + (lo - 0xDC00);
            } else if (v >= 0xDC00 && v <= 0xDFFF) {
              return false;  // lone low surrogate
            }
            if (v == 0) return false;
            if (!emitUtf8(v)) return false;
            break;
          }
          default: return false;
        }
        p++;
      } else if (c < 0x80) {
        if (!emit(c)) return false;
        p++;
      } else {
        // Validate one UTF-8 sequence (no overlongs, no surrogates,
        // nothing above U+10FFFF) and copy it byte-exact.
        int len = (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 :
                  (c & 0xF8) == 0xF0 ? 4 : 0;
        if (!len || c == 0xC0 || c == 0xC1 || c > 0xF4) return false;
        uint32_t cp = c & (0x7F >> len);
        for (int i = 1; i < len; i++) {
          unsigned char cc = (unsigned char)p[i];
          if ((cc & 0xC0) != 0x80) return false;
          cp = (cp << 6) | (cc & 0x3F);
        }
        uint32_t minCp = len == 2 ? 0x80 : len == 3 ? 0x800 : 0x10000;
        if (cp < minCp || cp > 0x10FFFF ||
            (cp >= 0xD800 && cp <= 0xDFFF))
          return false;
        for (int i = 0; i < len; i++) if (!emit((unsigned char)p[i])) return false;
        p += len;
      }
    }
    if (*p != '"') return false;
    p++;
    out[n] = 0;
    return true;
  };
  ws();
  if (*p != '{') return -1;
  p++;
  ws();
  int count = 0;
  if (*p == '}') {
    p++; ws();
    return *p == 0 ? 0 : -1;
  }
  while (true) {
    if (count >= maxFields) return -1;
    JsonField& f = fields[count];
    f.value[0] = 0; f.num = 0; f.boolean = false; f.kind = 0;
    ws();
    if (!parseString(f.key, sizeof(f.key))) return -1;
    for (int i = 0; i < count; i++)
      if (strcmp(fields[i].key, f.key) == 0) return -1;  // duplicate key
    ws();
    if (*p != ':') return -1;
    p++;
    ws();
    if (*p == '"') {
      f.kind = 0;
      if (!parseString(f.value, sizeof(f.value))) return -1;
    } else if (strncmp(p, "true", 4) == 0) {
      f.kind = 2; f.boolean = true; p += 4;
    } else if (strncmp(p, "false", 5) == 0) {
      f.kind = 2; f.boolean = false; p += 5;
    } else if (strncmp(p, "null", 4) == 0) {
      f.kind = 3; p += 4;
    } else if (*p == '-' || (*p >= '0' && *p <= '9')) {
      char* end = nullptr;
      long v = strtol(p, &end, 10);
      if (end == p || *end == '.' || *end == 'e' || *end == 'E') return -1;
      f.kind = 1; f.num = v; p = end;
    } else {
      return -1;  // nested object/array or garbage: refused
    }
    count++;
    ws();
    if (*p == ',') { p++; continue; }
    if (*p == '}') { p++; break; }
    return -1;
  }
  ws();
  return *p == 0 ? count : -1;
}

// --- HTTP proxy framing / Origin validation (v1.1.2 audit A1/A2) ----------
// Bytes of an already-buffered body chunk that may be forwarded upstream
// without exceeding the declared Content-Length. Excess bytes (pipelined
// garbage / smuggled second request in the same TCP segment) are dropped
// by the caller, never forwarded.
inline size_t bodyBytesToForward(size_t alreadyGot, size_t want,
                                 size_t available) {
  if (alreadyGot >= want) return 0;
  size_t remaining = want - alreadyGot;
  return available < remaining ? available : remaining;
}

inline bool asciiEqNoCase(const char* a, size_t aLen, const char* b) {
  size_t bLen = strlen(b);
  if (aLen != bLen) return false;
  for (size_t i = 0; i < aLen; i++) {
    char ca = a[i], cb = b[i];
    if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
    if (ca != cb) return false;
  }
  return true;
}

// Exact Origin/Referer validation for the plain-form POST /setup (the one
// write without a custom CSRF header). The value must be an http:// URL
// whose authority is EXACTLY the setup AP address, xoads.local, or the
// device's current LAN IP, with no userinfo and no port other than 80.
// Substring matching here was audit finding A1: a third-party hostname
// like xoads.local.attacker.example used to pass.
inline bool originHostAllowed(const char* url, const char* localIp) {
  if (!url || !*url) return false;
  const char* p = url;
  // Scheme: exactly "http://" (case-insensitive). https, scheme-relative
  // and "null" (sandboxed/file origins) are all refused.
  if (!asciiEqNoCase(p, 4, "http") || strncmp(p + 4, "://", 3) != 0)
    return false;
  p += 7;
  // Authority runs until the first path/query/fragment delimiter.
  const char* authEnd = p;
  while (*authEnd && *authEnd != '/' && *authEnd != '?' && *authEnd != '#') {
    unsigned char c = (unsigned char)*authEnd;
    if (c <= 0x20 || c == 0x7f || c == '\\' || c == '@') return false;
    authEnd++;
  }
  if (authEnd == p) return false;  // empty authority
  // Optional port: only ":80" (the panel's own port) is expected.
  const char* hostEnd = authEnd;
  for (const char* q = p; q < authEnd; q++) {
    if (*q == ':') {
      if (hostEnd != authEnd) return false;  // second colon: malformed
      hostEnd = q;
      if (!asciiEqNoCase(q + 1, (size_t)(authEnd - (q + 1)), "80"))
        return false;
    }
  }
  if (hostEnd == p) return false;  // empty host (":80")
  size_t hostLen = (size_t)(hostEnd - p);
  if (asciiEqNoCase(p, hostLen, "192.168.4.1")) return true;
  if (asciiEqNoCase(p, hostLen, "xoads.local")) return true;
  if (localIp && *localIp && strcmp(localIp, "0.0.0.0") != 0 &&
      asciiEqNoCase(p, hostLen, localIp))
    return true;
  return false;
}

// --- token bucket rate limiting -------------------------------------------
// Replaces the fixed-window counter (600-query bursts at window edges,
// slot-0 eviction resetting strangers). Tokens refill continuously;
// burst is capped at one second of rate.
struct TokenBucket {
  uint32_t ip = 0;
  uint32_t tokensMilli = 0;
  uint32_t lastMs = 0;
  uint32_t lastUseMs = 0;
};
inline bool bucketAllow(TokenBucket& b, uint32_t nowMs, uint32_t ratePerSec) {
  uint32_t cap = ratePerSec * 1000;
  if (b.lastMs == 0 && b.tokensMilli == 0) {
    b.tokensMilli = cap;
  } else {
    uint32_t elapsed = nowMs - b.lastMs;
    uint64_t refill = (uint64_t)elapsed * ratePerSec;  // milli-tokens
    uint64_t t = (uint64_t)b.tokensMilli + refill;
    b.tokensMilli = t > cap ? cap : (uint32_t)t;
  }
  b.lastMs = nowMs;
  b.lastUseMs = nowMs;
  if (b.tokensMilli < 1000) return false;
  b.tokensMilli -= 1000;
  return true;
}

}  // namespace xoads
