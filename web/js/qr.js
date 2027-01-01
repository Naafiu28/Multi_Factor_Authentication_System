// Draws a QR code (ISO 18004): bytes only, error correction level M, versions 1 to 10.

// For each version: data bytes in all, error bytes for each block, blocks, centres of the small squares
const VERSIONS = [
  [16, 10, 1, []], [28, 16, 1, [6, 18]], [44, 26, 1, [6, 22]], [64, 18, 2, [6, 26]], [86, 24, 2, [6, 30]],
  [108, 16, 4, [6, 34]], [124, 18, 4, [6, 22, 38]], [154, 22, 4, [6, 24, 42]], [182, 22, 5, [6, 26, 46]], [216, 26, 5, [6, 28, 50]],
];

// Arithmetic in GF(256), for the error correction
const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
for (let i = 0, x = 1; i < 255; i++) {
  EXP[i] = EXP[i + 255] = x;
  LOG[x] = i;
  x = (x << 1) ^ (x > 127 ? 0x11d : 0);
}
const times = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);

function errorBytes(data, count) {
  let generator = [1];
  for (let i = 0; i < count; i++) {
    const next = [...generator, 0];
    generator.forEach((value, k) => { next[k + 1] ^= times(value, EXP[i]); });
    generator = next;
  }
  const rest = [...data, ...new Array(count).fill(0)];
  for (let i = 0; i < data.length; i++) {
    const lead = rest[i];
    if (lead) generator.forEach((value, k) => { rest[i + k] ^= times(value, lead); });
  }
  return rest.slice(data.length);
}

function remainder(value, divisor, bits) {
  let rest = value << bits;
  for (let i = 31; i >= bits; i--) if (rest & (1 << i)) rest ^= divisor << (i - bits);
  return (value << bits) | rest;
}

const MASKS = [
  (r, c) => (r + c) % 2 === 0, (r) => r % 2 === 0, (r, c) => c % 3 === 0, (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0, (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0, (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
];

export function qr(text) {
  const bytes = new TextEncoder().encode(text);
  const version = VERSIONS.findIndex(([capacity], i) => bytes.length + (i < 9 ? 2 : 3) <= capacity) + 1;
  if (!version) throw new Error('too long for this QR code');
  const [capacity, errors, blocks, centres] = VERSIONS[version - 1];

  // The text as bits: a mark for "bytes", the length, the bytes, padding
  let bits = `0100${bytes.length.toString(2).padStart(version < 10 ? 8 : 16, '0')}`;
  for (const b of bytes) bits += b.toString(2).padStart(8, '0');
  bits += '0'.repeat(Math.min(4, capacity * 8 - bits.length));
  bits += '0'.repeat((8 - (bits.length % 8)) % 8);
  const data = bits.match(/.{8}/g).map((byte) => parseInt(byte, 2));
  for (let pad = 0xec; data.length < capacity; pad ^= 0xec ^ 0x11) data.push(pad);

  // Cut into blocks, add error bytes, and weave the blocks together
  const short = Math.floor(capacity / blocks), long = capacity % blocks;
  const parts = [];
  for (let i = 0, at = 0; i < blocks; i++) {
    const size = short + (i >= blocks - long ? 1 : 0);
    parts.push(data.slice(at, at += size));
  }
  const checks = parts.map((part) => errorBytes(part, errors));
  const stream = [];
  for (let i = 0; i <= short; i++) for (const part of parts) if (i < part.length) stream.push(part[i]);
  for (let i = 0; i < errors; i++) for (const check of checks) stream.push(check[i]);

  // The fixed shapes
  const size = version * 4 + 17;
  const grid = Array.from({ length: size }, () => new Array(size).fill(null));
  const set = (r, c, dark) => { if (r >= 0 && c >= 0 && r < size && c < size) grid[r][c] = dark ? 1 : 0; };
  for (const [r, c] of [[0, 0], [0, size - 7], [size - 7, 0]]) {
    for (let y = -1; y < 8; y++) {
      for (let x = -1; x < 8; x++) {
        const ring = Math.max(Math.abs(x - 3), Math.abs(y - 3));
        set(r + y, c + x, ring !== 2 && ring < 4);
      }
    }
  }
  for (const r of centres) {
    for (const c of centres) {
      if (grid[r][c] !== null) continue;
      for (let y = -2; y < 3; y++) for (let x = -2; x < 3; x++) set(r + y, c + x, Math.max(Math.abs(x), Math.abs(y)) !== 1);
    }
  }
  for (let i = 8; i < size - 8; i++) {
    set(6, i, i % 2 === 0);
    set(i, 6, i % 2 === 0);
  }
  if (version > 6) {
    const info = remainder(version, 0x1f25, 12);
    for (let i = 0; i < 18; i++) {
      const r = Math.floor(i / 3), c = size - 11 + (i % 3);
      set(r, c, (info >> i) & 1);
      set(c, r, (info >> i) & 1);
    }
  }
  const format = (mask, target) => {
    const info = remainder(mask, 0x537, 10) ^ 0x5412; // level M is 00
    for (let i = 0; i < 15; i++) {
      const bit = (info >> i) & 1;
      target[i < 6 ? i : i < 8 ? i + 1 : size - 15 + i][8] = bit;
      target[8][i < 8 ? size - 1 - i : i < 9 ? 7 : 14 - i] = bit;
    }
    target[size - 8][8] = 1;
  };
  format(0, grid);
  const fixed = grid.map((row) => row.map((cell) => cell !== null));

  // The bits run up and down in pairs of columns, from the right
  let n = 0;
  for (let right = size - 1, up = true; right > 0; right -= 2, up = !up) {
    if (right === 6) right--;
    for (let step = 0; step < size; step++) {
      const r = up ? size - 1 - step : step;
      for (const c of [right, right - 1]) {
        if (!fixed[r][c]) grid[r][c] = ((stream[n >> 3] ?? 0) >> (7 - (n++ & 7))) & 1;
      }
    }
  }

  // Eight patterns can be laid over it. The calmest picture reads best.
  const pictures = MASKS.map((flip, mask) => {
    const picture = grid.map((row, r) => row.map((cell, c) => (fixed[r][c] ? cell : cell ^ flip(r, c))));
    format(mask, picture);
    return picture;
  });
  return pictures.reduce((best, one) => (unrest(one) < unrest(best) ? one : best));
}

function unrest(grid) {
  const size = grid.length;
  let score = 0, dark = 0;
  for (const lines of [grid, grid.map((_, c) => grid.map((row) => row[c]))]) {
    for (const line of lines) {
      const row = line.join('');
      for (const run of row.match(/0{5,}|1{5,}/g) ?? []) score += run.length - 2;
      score += 40 * ((row.match(/(?=10111010000)/g)?.length ?? 0) + (row.match(/(?=00001011101)/g)?.length ?? 0));
    }
  }
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      dark += grid[r][c];
      if (r && c && grid[r][c] === grid[r - 1][c] && grid[r][c] === grid[r][c - 1] && grid[r][c] === grid[r - 1][c - 1]) score += 3;
    }
  }
  return score + 10 * Math.floor(Math.abs(dark / size / size - 0.5) * 20);
}

// One path, with the four empty rows around it that cameras need
export function qrPicture(text, label) {
  const grid = qr(text);
  const path = grid.map((row, r) => row.map((cell, c) => (cell ? `M${c + 4} ${r + 4}h1v1h-1z` : '')).join('')).join('');
  const size = grid.length + 8;
  return `<svg class="qr" viewBox="0 0 ${size} ${size}" role="img" aria-label="${label}" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h${size}v${size}H0z"/><path d="${path}"/></svg>`;
}
