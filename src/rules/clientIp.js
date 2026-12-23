const net = require('node:net');

// The key that per-address limits count under. An IPv4 address is used as it
// is. An IPv6 address is cut to its /56 network: one home or server is given
// at least a /64 (often a /56), so counting each full IPv6 address separately
// let anyone get a fresh limit from every one of billions of addresses they
// already own. /56 is what express-rate-limit 8 uses by default.
const IPV6_PREFIX_GROUPS = 3.5; // 56 bits = three and a half 16-bit groups

function ipv6Groups(ip) {
  let s = ip;
  // A trailing dotted IPv4 part (::ffff:1.2.3.4, 64:ff9b::1.2.3.4) is two groups.
  const v4 = s.match(/^(.*:)(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (v4) {
    const [a, b, c, d] = v4.slice(2).map(Number);
    s = v4[1] + ((a << 8) | b).toString(16) + ':' + ((c << 8) | d).toString(16);
  }
  const [head, tail] = s.split('::');
  const left = head ? head.split(':') : [];
  const right = tail === undefined ? [] : tail ? tail.split(':') : [];
  const fill = tail === undefined ? [] : Array(8 - left.length - right.length).fill('0');
  return [...left, ...fill, ...right].map(g => parseInt(g, 16));
}

// The bare address: an IPv4-mapped IPv6 address as plain IPv4, without
// brackets or an IPv6 zone ("%eth0"). The zone is cut with indexOf, because
// /%.*$/ takes quadratic time on a long run of "%".
function bareIp(raw) {
  let ip = String(raw || '').trim();
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mapped) return mapped[1];
  if (ip.startsWith('[')) ip = ip.slice(1);
  if (ip.endsWith(']')) ip = ip.slice(0, -1);
  const zone = ip.indexOf('%');
  return zone === -1 ? ip : ip.slice(0, zone);
}

function ipKey(raw) {
  const ip = bareIp(raw);
  if (!ip) return '';
  if (!net.isIPv6(ip)) return ip;
  const g = ipv6Groups(ip);
  const whole = Math.floor(IPV6_PREFIX_GROUPS);
  const kept = g.slice(0, whole).map(x => x.toString(16));
  kept.push((g[whole] & 0xff00).toString(16));
  return kept.join(':') + '::/56';
}

// Which X-Forwarded-For hops Express may step past to find the visitor.
//
// On Railway a visit passes a CDN node (CDN77, AS60068) and then Railway's
// edge. The edge replaces any X-Forwarded-For the visitor sent and writes
// "<visitor>, <CDN node>": the rightmost entry is whoever connected to the
// edge. With `trust proxy = 1` Express took that entry, the CDN node, and every
// visitor behind one node shared one rate limit and one free quota.
//
// CDN77 nodes come from hundreds of address blocks (152.233.x in Singapore,
// 84.17.x in the US, Dec 2026), so they are trusted by position, not address:
//   hop 0  the direct peer, Railway's proxy. Trusted as before, so req.secure
//          and the secure session cookie keep working.
//   hop 1  the rightmost X-Forwarded-For entry, written by Railway's edge.
//   hop 2+ stepped past only while the address is one no visitor can have
//          (private, loopback, link-local, shared 100.64/10).
// The first other address is the visitor. With no CDN in the path the chain
// is just "<visitor>", and Express falls back to it. A forged entry is never
// read while Railway replaces the header, as its staff state and as measured.
const INTERNAL_RANGES = new net.BlockList();
for (const [addr, bits] of [['100.64.0.0', 10], ['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16],
  ['127.0.0.0', 8], ['169.254.0.0', 16]]) INTERNAL_RANGES.addSubnet(addr, bits, 'ipv4');
for (const [addr, bits] of [['fc00::', 7], ['fe80::', 10], ['::1', 128]]) INTERNAL_RANGES.addSubnet(addr, bits, 'ipv6');

function isInternalAddress(raw) {
  const ip = bareIp(raw);
  const family = net.isIPv4(ip) ? 'ipv4' : net.isIPv6(ip) ? 'ipv6' : null;
  return family !== null && INTERNAL_RANGES.check(ip, family);
}

// For app.set('trust proxy', trustProxy). Express calls it with each address,
// the direct peer first (hop 0), then X-Forwarded-For from right to left.
function trustProxy(addr, hop) {
  return hop <= 1 || isInternalAddress(addr);
}

module.exports = { ipKey, isInternalAddress, trustProxy, bareIp };
