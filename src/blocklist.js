// Destinations the MathTests Browser refuses to open. MathTests is a site for students, so the
// defaults cover adult content, gambling and a few well-known anonymiser/proxy services (proxying
// a proxy would defeat the per-user limits and the blocklist itself). The owner can add more
// with the BLOCKED_HOSTS environment variable (comma-separated domains; subdomains are included).
//
// This is a best-effort list, not a complete content filter. See PROXY_ARCHITECTURE.md.

export const DEFAULT_BLOCKED_DOMAINS = [
  // adult
  "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com", "youporn.com",
  "onlyfans.com", "chaturbate.com", "stripchat.com", "spankbang.com", "rule34.xxx",
  "e-hentai.org", "nhentai.net", "fansly.com", "brazzers.com", "eporner.com",
  // gambling
  "stake.com", "stake.us", "roobet.com", "bet365.com", "draftkings.com", "fanduel.com",
  "pokerstars.com", "888casino.com", "bovada.lv", "unibet.com", "betway.com", "csgoroll.com",
  "gamdom.com", "rollbit.com", "bc.game", "duelbits.com",
  // anonymisers / other web proxies
  "croxyproxy.com", "hide.me", "hidemyass.com", "proxysite.com", "kproxy.com",
  "torproject.org",
];

const TLD_BLOCK = ["xxx", "porn", "sex", "adult", "casino", "bet", "poker"];

function escape(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Builds the RegExp list wisp-js uses for hostname_blacklist. */
export function buildBlocklist(extra = "") {
  const extraDomains = extra
    .split(",")
    .map((d) => d.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, ""))
    .filter((d) => /^[a-z0-9.-]+\.[a-z]{2,}$/.test(d));
  const domains = [...new Set([...DEFAULT_BLOCKED_DOMAINS, ...extraDomains])];
  return [
    ...domains.map((d) => new RegExp(`(^|\\.)${escape(d)}\\.?$`, "i")),
    new RegExp(`\\.(${TLD_BLOCK.join("|")})\\.?$`, "i"),
  ];
}

export function isBlocked(hostname, list) {
  return list.some((re) => re.test(hostname));
}
