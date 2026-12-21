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
static const char kCatMalware[] =
  "coinhive.com coinimp.com cryptoloot.pro minero.cc webmine.cz "
  "authedmine.com minemytraffic.com coinpot.co eobot.com freebitco.in "
  "grabify.link iplogger.org iplogger.com 2no.co iplogger.ru "
  "blasze.com blasze.tk blasze.ml checkshorturl.com unshorten.it "
  "getlinkinfo.com wheregoes.com urlex.org urlscan.io virustotal.com "
  "phishtank.com openphish.com urlhaus.abuse.ch malwarebazaar.abuse.ch "
  "threatfox.abuse.ch feodotracker.abuse.ch sslbl.abuse.ch "
  "tk ml ga cf gq top xyz click zip mov "
  "country kim loan men party review science trade web cam "
  "download racing stream win bid date faith loan mom "
  "accountant cricket gdn icu rest bar buzz cyou "
  "cfd sbs bond uno quest lol mom pics hair "
  "beauty makeup skin care homes autos boats yachts";

inline bool blobMatch(const char* blob, const char* domain) {
  const char* p = blob;
  while (*p) {
    while (*p == ' ') p++;
    if (!*p) break;
    const char* start = p;
    while (*p && *p != ' ') p++;
    size_t len = (size_t)(p - start);
    size_t dl = strlen(domain);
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
inline bool isPrivateIPv4(const uint8_t ip[4]) {
  return ip[0] == 0 || ip[0] == 10 || ip[0] == 127 ||
         (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) ||
         (ip[0] == 192 && ip[1] == 168) ||
         (ip[0] == 169 && ip[1] == 254) ||
         (ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127);  // CGNAT
}
inline bool isPrivateIPv6(const uint8_t ip[16]) {
  bool loopback = true, unspecified = true;
  for (int i = 0; i < 16; i++) {
    if (ip[i] != (i == 15 ? 1 : 0)) loopback = false;
    if (ip[i] != 0) unspecified = false;
  }
  if (loopback || unspecified) return true;
  if ((ip[0] & 0xFE) == 0xFC) return true;              // fc00::/7 ULA
  if (ip[0] == 0xFE && (ip[1] & 0xC0) == 0x80) return true;  // fe80::/10
  // IPv4-mapped ::ffff:a.b.c.d
  bool mapped = true;
  for (int i = 0; i < 10; i++) if (ip[i] != 0) mapped = false;
  if (mapped && ip[10] == 0xFF && ip[11] == 0xFF) return isPrivateIPv4(ip + 12);
  return false;
}
// True if any A/AAAA answer in the packet points at a private address.
inline bool answerHasPrivateAddress(const uint8_t* pkt, size_t len) {
  using namespace dnsutil;
  if (len < 12) return false;
  size_t pos = 12;
  uint16_t qd = get16(pkt + 4);
  for (int i = 0; i < qd; i++) {
    int n = skipName(pkt, len, pos);
    if (n < 0 || (size_t)n + 4 > len) return false;
    pos = (size_t)n + 4;
  }
  uint16_t total = get16(pkt + 6) + get16(pkt + 8) + get16(pkt + 10);
  for (int i = 0; i < total; i++) {
    int n = skipName(pkt, len, pos);
    if (n < 0 || (size_t)n + 10 > len) return false;
    pos = (size_t)n;
    uint16_t type = get16(pkt + pos), rdlen = get16(pkt + pos + 8);
    const uint8_t* rd = pkt + pos + 10;
    if (pos + 10 + rdlen > len) return false;
    if (type == 1 && rdlen == 4 && isPrivateIPv4(rd)) return true;
    if (type == 28 && rdlen == 16 && isPrivateIPv6(rd)) return true;
    pos += 10 + rdlen;
  }
  return false;
}

// --- version comparison ("v1.2.3" / "1.2") -------------------------------
inline bool parseVersion(const char* s, int out[3]) {
  if (!s) return false;
  if (*s == 'v' || *s == 'V') s++;
  out[0] = out[1] = out[2] = 0;
  for (int part = 0; part < 3; part++) {
    if (*s < '0' || *s > '9') return part > 0;
    out[part] = (int)strtol(s, (char**)&s, 10);
    if (*s == '.') { s++; continue; }
    break;
  }
  return true;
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
inline bool validHttpsUrl(const char* s) {
  if (!s) return false;
  if (strncmp(s, "https://", 8) != 0) return false;
  const char* host = s + 8;
  if (!*host) return false;
  for (const char* p = host; *p; p++)
    if (*p == ' ' || *p == '"' || *p == '\'' || *p == '<' || *p == '>') return false;
  const char* slash = strchr(host, '/');
  size_t hostLen = slash ? (size_t)(slash - host) : strlen(host);
  return hostLen >= 4 && memchr(host, '.', hostLen) != nullptr;
}
// Comma/semicolon separated domain list; empty is valid.
inline bool validDomainList(const char* s) {
  if (!s) return false;
  char buf[1024];
  if (strlen(s) >= sizeof(buf)) return false;
  strcpy(buf, s);
  for (char* p = buf; *p; p++) if (*p == ';') *p = ',';
  char* save = nullptr;
  for (char* tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(nullptr, ",", &save)) {
    while (*tok == ' ') tok++;
    if (!*tok) continue;
    // local-record form name=IP is validated by the caller separately;
    // here a bare token must normalize as a domain.
    char norm[256];
    if (!dnsutil::normalizeDomain(tok, norm, sizeof(norm))) return false;
  }
  return true;
}

}  // namespace xoads
