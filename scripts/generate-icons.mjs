import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const iconsDir = path.resolve(__dirname, "../apps/desktop/src-tauri/icons");
fs.mkdirSync(iconsDir, { recursive: true });

function lerp(a, b, t) {
  return a + (b - a) * t;
}

function insideRoundedRect(x, y, w, h, r) {
  if (x < 0 || y < 0 || x > w || y > h) return false;
  const cx = x < r ? r - x : x > w - r ? x - (w - r) : 0;
  const cy = y < r ? r - y : y > h - r ? y - (h - r) : 0;
  return cx * cx + cy * cy <= r * r;
}

function pointInPoly(x, y, poly) {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i];
    const [xj, yj] = poly[j];
    const intersect =
      yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi + 1e-7) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

function samplePixel(x, y, uninstaller) {
  if (!insideRoundedRect(x, y, 64, 64, 12)) return [0, 0, 0, 0];

  const dx = (x - 32) / 24;
  const dy = (y - 34) / 24;
  const dist = Math.sqrt(dx * dx + dy * dy);
  const glow = Math.pow(Math.max(0, 1 - dist), 2.2) * 0.24;

  let [r, g, b] = uninstaller
    ? [239 * glow, 68 * glow, 68 * glow]
    : [16 * glow, 185 * glow, 129 * glow];

  if (uninstaller) {
    const shield = [
      [32, 11],
      [49, 20],
      [45, 42],
      [32, 54],
      [19, 42],
      [15, 20],
    ];
    const facet = [
      [32, 11],
      [49, 20],
      [45, 42],
      [32, 54],
    ];
    const cross = [
      [24, 25],
      [28, 25],
      [32, 30],
      [36, 25],
      [40, 25],
      [34, 33],
      [40, 41],
      [36, 41],
      [32, 36],
      [28, 41],
      [24, 41],
      [30, 33],
    ];
    if (pointInPoly(x, y, shield)) {
      const t = Math.min(1, Math.max(0, ((x - 14) / 36) * 0.45 + ((y - 12) / 42) * 0.55));
      r = lerp(245, 239, t);
      g = lerp(158, 68, t);
      b = lerp(11, 68, t);
      if (pointInPoly(x, y, facet)) {
        r = lerp(r, 251, 0.18);
        g = lerp(g, 191, 0.18);
        b = lerp(b, 36, 0.18);
      }
      if (pointInPoly(x, y, cross)) {
        r = 0;
        g = 0;
        b = 0;
      }
    }
  } else {
    const shackle = [
      [22, 28],
      [22, 19],
      [32, 11],
      [42, 19],
      [42, 28],
      [37, 28],
      [37, 21],
      [32, 17],
      [27, 21],
      [27, 28],
    ];
    const body = [
      [15, 28],
      [49, 28],
      [52, 37],
      [32, 54],
      [12, 37],
    ];
    const facet = [
      [32, 28],
      [49, 28],
      [52, 37],
      [32, 54],
    ];
    const keyhole = [
      [32, 34],
      [36, 39],
      [33, 47],
      [31, 47],
      [28, 39],
    ];
    if (pointInPoly(x, y, shackle)) {
      r = 6;
      g = 182;
      b = 212;
    }
    if (pointInPoly(x, y, body)) {
      const t = Math.min(1, Math.max(0, ((x - 16) / 32) * 0.5 + ((y - 12) / 42) * 0.5));
      r = lerp(16, 6, t);
      g = lerp(185, 182, t);
      b = lerp(129, 212, t);
      if (pointInPoly(x, y, facet)) {
        r = lerp(r, 52, 0.22);
        g = lerp(g, 211, 0.22);
        b = lerp(b, 153, 0.22);
      }
      if (pointInPoly(x, y, keyhole)) {
        r = 0;
        g = 0;
        b = 0;
      }
    }
  }
  return [r, g, b, 255];
}

function renderIcon(size, uninstaller) {
  const buf = Buffer.alloc(size * size * 4);
  for (let py = 0; py < size; py++) {
    for (let px = 0; px < size; px++) {
      let ar = 0,
        ag = 0,
        ab = 0,
        aa = 0;
      for (let sy = 0; sy < 4; sy++) {
        for (let sx = 0; sx < 4; sx++) {
          const u = ((px + (sx + 0.5) * 0.25) / size) * 64;
          const v = ((py + (sy + 0.5) * 0.25) / size) * 64;
          const [r, g, b, a] = samplePixel(u, v, uninstaller);
          ar += r;
          ag += g;
          ab += b;
          aa += a;
        }
      }
      const idx = (py * size + px) * 4;
      buf[idx] = Math.min(255, Math.max(0, Math.round(ar / 16)));
      buf[idx + 1] = Math.min(255, Math.max(0, Math.round(ag / 16)));
      buf[idx + 2] = Math.min(255, Math.max(0, Math.round(ab / 16)));
      buf[idx + 3] = Math.min(255, Math.max(0, Math.round(aa / 16)));
    }
  }
  return buf;
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) {
      const mask = -(crc & 1);
      crc = (crc >>> 1) ^ (0xedb88320 & mask);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(tag, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const tagBuf = Buffer.from(tag, "ascii");
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([tagBuf, data])), 0);
  return Buffer.concat([len, tagBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    raw[y * (stride + 1)] = 0;
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", zlib.deflateSync(raw)),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

function encodeIcoDib(size, rgba) {
  const header = Buffer.alloc(40);
  header.writeUInt32LE(40, 0);
  header.writeInt32LE(size, 4);
  header.writeInt32LE(size * 2, 8);
  header.writeUInt16LE(1, 12);
  header.writeUInt16LE(32, 14);
  header.writeUInt32LE(size * size * 4, 20);

  const pixels = Buffer.alloc(size * size * 4);
  let p = 0;
  for (let y = size - 1; y >= 0; y--) {
    for (let x = 0; x < size; x++) {
      const idx = (y * size + x) * 4;
      pixels[p++] = rgba[idx + 2];
      pixels[p++] = rgba[idx + 1];
      pixels[p++] = rgba[idx];
      pixels[p++] = rgba[idx + 3];
    }
  }
  const andMask = Buffer.alloc(Math.ceil(size / 32) * 4 * size);
  return Buffer.concat([header, pixels, andMask]);
}

function buildIco(uninstaller) {
  const sizes = [16, 32, 48, 256];
  const entries = sizes.map((s) => {
    const rgba = renderIcon(s, uninstaller);
    return { s, data: s === 256 ? encodePng(s, s, rgba) : encodeIcoDib(s, rgba) };
  });

  const dir = Buffer.alloc(6);
  dir.writeUInt16LE(0, 0);
  dir.writeUInt16LE(1, 2);
  dir.writeUInt16LE(entries.length, 4);

  let offset = 6 + entries.length * 16;
  const headers = entries.map(({ s, data }) => {
    const h = Buffer.alloc(16);
    h[0] = s >= 256 ? 0 : s;
    h[1] = s >= 256 ? 0 : s;
    h.writeUInt16LE(1, 4);
    h.writeUInt16LE(32, 6);
    h.writeUInt32LE(data.length, 8);
    h.writeUInt32LE(offset, 12);
    offset += data.length;
    return h;
  });

  return Buffer.concat([dir, ...headers, ...entries.map((e) => e.data)]);
}

fs.writeFileSync(path.join(iconsDir, "32x32.png"), encodePng(32, 32, renderIcon(32, false)));
fs.writeFileSync(path.join(iconsDir, "128x128.png"), encodePng(128, 128, renderIcon(128, false)));
fs.writeFileSync(path.join(iconsDir, "128x128@2x.png"), encodePng(256, 256, renderIcon(256, false)));
fs.writeFileSync(path.join(iconsDir, "icon.ico"), buildIco(false));
fs.writeFileSync(path.join(iconsDir, "uninstaller.ico"), buildIco(true));
console.log(`Generated ShardLock icons in ${iconsDir}`);
