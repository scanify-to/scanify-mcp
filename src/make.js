// Things Scanify makes rather than checks: passwords and QR codes. Both are
// made right here. Nothing is sent to Scanify's website, logged or kept.
import { readFileSync } from 'node:fs';
import { randomInt } from 'node:crypto';
import zlib from 'node:zlib';
import qrcode from 'qrcode-generator';

// Without the characters that are easy to mix up: I, l, 1, O, 0 and |.
const LETTERS = 'abcdefghijkmnopqrstuvwxyz';
const SETS = ['ABCDEFGHJKLMNPQRSTUVWXYZ', LETTERS, '23456789'];
const SYMBOLS = '!@#$%^&*()-_=+[]{};:,.?/~';
const pick = from => from[randomInt(from.length)];

let words = null;
export function makePassword({ kind = 'password', length = 24, words: count = 6, symbols = true } = {}) {
  if (kind === 'passphrase') {
    words ||= readFileSync(new URL('./rules/eff-large-wordlist.txt', import.meta.url), 'utf8').trim().split(/\r?\n/);
    const parts = Array.from({ length: count }, () => pick(words));
    parts[randomInt(count)] += randomInt(10);
    return { value: parts.join('-'), bits: Math.floor(count * Math.log2(words.length) + Math.log2(count * 10)) };
  }
  const sets = symbols ? [...SETS, SYMBOLS] : SETS;
  const all = sets.join('');
  let value;
  // Drawn again until every kind of character is in it, which costs less than one bit.
  do { value = Array.from({ length }, () => pick(all)).join(''); } while (!sets.every(set => [...value].some(c => set.includes(c))));
  return { value, bits: Math.floor(length * Math.log2(all.length)) - 1 };
}

// ── QR codes ────────────────────────────────────────────────────────────────
const QUIET = 4; // the white edge a scanner needs, in squares
function squares(text) {
  qrcode.stringToBytes = qrcode.stringToBytesFuncs['UTF-8'];
  const code = qrcode(0, 'M');
  code.addData(text);
  code.make();
  return { n: code.getModuleCount(), dark: (r, c) => code.isDark(r, c) };
}

export function qrSvg(text) {
  const { n, dark } = squares(text);
  const side = n + QUIET * 2;
  let d = '';
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) {
    if (!dark(r, c)) continue;
    let w = 1;
    while (c + w < n && dark(r, c + w)) w++;
    d += `M${c + QUIET} ${r + QUIET}h${w}v1h-${w}z`;
    c += w;
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${side} ${side}" width="512" height="512" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h${side}v${side}H0z"/><path d="${d}"/></svg>`;
}

// zlib.crc32 is missing from older Node versions; those get the plain one.
const TABLE = Array.from({ length: 256 }, (_, i) => { let c = i; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc = zlib.crc32 || (buf => { let c = 0xffffffff; for (const b of buf) c = TABLE[(c ^ b) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; });
function chunk(type, data) {
  const body = Buffer.concat([Buffer.from(type, 'latin1'), data]);
  const out = Buffer.alloc(body.length + 8);
  out.writeUInt32BE(data.length, 0);
  body.copy(out, 4);
  out.writeUInt32BE(crc(body) >>> 0, body.length + 4);
  return out;
}
// A black and white PNG, one bit a pixel: a few hundred bytes to a few KB.
export function qrPng(text) {
  const { n, dark } = squares(text);
  const side = n + QUIET * 2;
  const scale = Math.max(4, Math.ceil(480 / side));
  const px = side * scale;
  const stride = Math.ceil(px / 8) + 1;
  const rows = [];
  for (let r = 0; r < side; r++) {
    const row = Buffer.alloc(stride, 0xff);
    row[0] = 0; // no filter
    for (let x = 0; x < px; x++) {
      const c = Math.floor(x / scale) - QUIET, y = r - QUIET;
      if (y >= 0 && y < n && c >= 0 && c < n && dark(y, c)) row[1 + (x >> 3)] &= ~(0x80 >> (x & 7));
    }
    for (let i = 0; i < scale; i++) rows.push(row);
  }
  const head = Buffer.alloc(13);
  head.writeUInt32BE(px, 0); head.writeUInt32BE(px, 4);
  head[8] = 1; // bit depth 1, greyscale, no interlacing
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', head), chunk('IDAT', zlib.deflateSync(Buffer.concat(rows), { level: 9 })), chunk('IEND', Buffer.alloc(0))]);
}
