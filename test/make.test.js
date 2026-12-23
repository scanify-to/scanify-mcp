// Passwords and QR codes, which are made on the machine the server runs on.
//
//   npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { inflateSync } from 'node:zlib';
import jsqr from 'jsqr';
import { makePassword, qrPng, qrSvg } from '../src/make.js';

test('passwords follow the options and never repeat', () => {
  const seen = new Set();
  for (let i = 0; i < 200; i++) seen.add(makePassword().value);
  assert.equal(seen.size, 200);
  assert.ok([...seen].every(p => p.length === 24 && !/[Il1O0|]/.test(p) && [/[A-Z]/, /[a-z]/, /[0-9]/, /[^A-Za-z0-9]/].every(kind => kind.test(p))));
  assert.match(makePassword({ length: 40, symbols: false }).value, /^[A-Za-z0-9]{40}$/);
  const phrase = makePassword({ kind: 'passphrase', words: 8 });
  // Four words in the list have a hyphen of their own.
  assert.equal(phrase.value.replace(/drop-down|felt-tip|t-shirt|yo-yo/g, 'word').split('-').length, 8);
  assert.ok(phrase.bits >= 100);
});

// A plain reader for the one kind of PNG make.js writes.
function pixels(png) {
  const side = png.readUInt32BE(16);
  let at = 8, idat = null;
  while (at < png.length) { const n = png.readUInt32BE(at); if (png.toString('latin1', at + 4, at + 8) === 'IDAT') idat = png.subarray(at + 8, at + 8 + n); at += n + 12; }
  const raw = inflateSync(idat), stride = Math.ceil(side / 8) + 1, out = new Uint8ClampedArray(side * side * 4);
  for (let y = 0; y < side; y++) for (let x = 0; x < side; x++) {
    const on = raw[y * stride + 1 + (x >> 3)] & (0x80 >> (x & 7)) ? 255 : 0;
    out.set([on, on, on, 255], (y * side + x) * 4);
  }
  return [out, side, side];
}
test('a QR code reads back as exactly what went in', () => {
  const read = jsqr.default || jsqr;
  for (const text of ['https://scanify.to', 'https://example.com/a?b=c&d=é', 'مرحبا', 'x'.repeat(1000)]) {
    assert.equal(read(...pixels(qrPng(text)))?.data, text);
    assert.match(qrSvg(text), /^<svg [^>]*>.*<\/svg>$/);
  }
});
