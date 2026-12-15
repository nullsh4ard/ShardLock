use std::fs;
use std::path::Path;

fn main() {
    ensure_icons();
    tauri_build::build();
}

fn ensure_icons() {
    let icons_dir = Path::new("icons");
    let _ = fs::create_dir_all(icons_dir);

    let p32 = icons_dir.join("32x32.png");
    let p128 = icons_dir.join("128x128.png");
    let p256 = icons_dir.join("128x128@2x.png");
    let pico = icons_dir.join("icon.ico");
    let puninst = icons_dir.join("uninstaller.ico");

    if !p32.exists() {
        let img = render_shardlock_icon(32, false);
        let _ = fs::write(&p32, encode_png(32, 32, &img));
    }
    if !p128.exists() {
        let img = render_shardlock_icon(128, false);
        let _ = fs::write(&p128, encode_png(128, 128, &img));
    }
    if !p256.exists() {
        let img = render_shardlock_icon(256, false);
        let _ = fs::write(&p256, encode_png(256, 256, &img));
    }
    if !pico.exists() {
        let ico = build_ico(false);
        let _ = fs::write(&pico, ico);
    }
    if !puninst.exists() {
        let ico = build_ico(true);
        let _ = fs::write(&puninst, ico);
    }
}

fn build_ico(uninstaller: bool) -> Vec<u8> {
    let sizes = [16u32, 32, 48, 256];
    let mut entries: Vec<(u32, Vec<u8>, bool)> = Vec::new();
    for &s in &sizes {
        let rgba = render_shardlock_icon(s, uninstaller);
        if s == 256 {
            entries.push((s, encode_png(s, s, &rgba), true));
        } else {
            entries.push((s, encode_ico_dib(s, &rgba), false));
        }
    }

    let count = entries.len() as u16;
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // type = ICO
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset = 6 + (entries.len() as u32) * 16;
    for (size, data, _) in &entries {
        let dim = if *size >= 256 { 0u8 } else { *size as u8 };
        out.push(dim);
        out.push(dim);
        out.push(0); // color count
        out.push(0); // reserved
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bpp
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }

    for (_, data, _) in entries {
        out.extend_from_slice(&data);
    }
    out
}

fn encode_ico_dib(size: u32, rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(size as i32).to_le_bytes());
    out.extend_from_slice(&((size * 2) as i32).to_le_bytes()); // color + AND mask
    out.extend_from_slice(&1u16.to_le_bytes()); // planes
    out.extend_from_slice(&32u16.to_le_bytes()); // bitCount
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&(size * size * 4).to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);

    // Bottom-up BGRA pixels
    for y in (0..size).rev() {
        for x in 0..size {
            let idx = ((y * size + x) * 4) as usize;
            out.push(rgba[idx + 2]); // B
            out.push(rgba[idx + 1]); // G
            out.push(rgba[idx]);     // R
            out.push(rgba[idx + 3]); // A
        }
    }

    // AND mask (all opaque/alpha-driven)
    let row_bytes = ((size + 31) / 32) * 4;
    out.resize(out.len() + (row_bytes * size) as usize, 0);
    out
}

fn render_shardlock_icon(size: u32, uninstaller: bool) -> Vec<u8> {
    let mut buf = vec![0u8; (size * size * 4) as usize];
    let s = size as f32;

    // 4x4 supersampling for crisp anti-aliased crystal edges
    for py in 0..size {
        for px in 0..size {
            let mut acc_r = 0.0f32;
            let mut acc_g = 0.0f32;
            let mut acc_b = 0.0f32;
            let mut acc_a = 0.0f32;

            for sy in 0..4 {
                for sx in 0..4 {
                    let u = ((px as f32 + (sx as f32 + 0.5) * 0.25) / s) * 64.0;
                    let v = ((py as f32 + (sy as f32 + 0.5) * 0.25) / s) * 64.0;
                    let (r, g, b, a) = sample_pixel(u, v, uninstaller);
                    acc_r += r;
                    acc_g += g;
                    acc_b += b;
                    acc_a += a;
                }
            }

            let idx = ((py * size + px) * 4) as usize;
            buf[idx] = (acc_r / 16.0).round().clamp(0.0, 255.0) as u8;
            buf[idx + 1] = (acc_g / 16.0).round().clamp(0.0, 255.0) as u8;
            buf[idx + 2] = (acc_b / 16.0).round().clamp(0.0, 255.0) as u8;
            buf[idx + 3] = (acc_a / 16.0).round().clamp(0.0, 255.0) as u8;
        }
    }
    buf
}

fn sample_pixel(x: f32, y: f32, uninstaller: bool) -> (f32, f32, f32, f32) {
    // Rounded pitch-black background (#000000), rx = 12 in 64x64 space
    if !inside_rounded_rect(x, y, 64.0, 64.0, 12.0) {
        return (0.0, 0.0, 0.0, 0.0);
    }

    // Subtle radial outer glow on #000000
    let dx = (x - 32.0) / 24.0;
    let dy = (y - 34.0) / 24.0;
    let dist = (dx * dx + dy * dy).sqrt();
    let glow = (1.0 - dist).max(0.0).powf(2.2) * 0.24;

    let (mut r, mut g, mut b) = if uninstaller {
        (239.0 * glow, 68.0 * glow, 68.0 * glow)
    } else {
        (16.0 * glow, 185.0 * glow, 129.0 * glow)
    };

    if uninstaller {
        // Faceted shield (#F59E0B -> #EF4444)
        let shield: &[(f32, f32)] = &[
            (32.0, 11.0),
            (49.0, 20.0),
            (45.0, 42.0),
            (32.0, 54.0),
            (19.0, 42.0),
            (15.0, 20.0),
        ];
        let facet: &[(f32, f32)] = &[(32.0, 11.0), (49.0, 20.0), (45.0, 42.0), (32.0, 54.0)];
        let cross: &[(f32, f32)] = &[
            (24.0, 25.0),
            (28.0, 25.0),
            (32.0, 30.0),
            (36.0, 25.0),
            (40.0, 25.0),
            (34.0, 33.0),
            (40.0, 41.0),
            (36.0, 41.0),
            (32.0, 36.0),
            (28.0, 41.0),
            (24.0, 41.0),
            (30.0, 33.0),
        ];
        if point_in_poly(x, y, shield) {
            let t = ((x - 14.0) / 36.0 * 0.45 + (y - 12.0) / 42.0 * 0.55).clamp(0.0, 1.0);
            r = lerp(245.0, 239.0, t);
            g = lerp(158.0, 68.0, t);
            b = lerp(11.0, 68.0, t);
            if point_in_poly(x, y, facet) {
                r = lerp(r, 251.0, 0.18);
                g = lerp(g, 191.0, 0.18);
                b = lerp(b, 36.0, 0.18);
            }
            if point_in_poly(x, y, cross) {
                r = 0.0;
                g = 0.0;
                b = 0.0;
            }
        }
    } else {
        // ShardLock emerald/cyan crystal padlock (#10B981 -> #06B6D4)
        let shackle: &[(f32, f32)] = &[
            (22.0, 28.0),
            (22.0, 19.0),
            (32.0, 11.0),
            (42.0, 19.0),
            (42.0, 28.0),
            (37.0, 28.0),
            (37.0, 21.0),
            (32.0, 17.0),
            (27.0, 21.0),
            (27.0, 28.0),
        ];
        let body: &[(f32, f32)] = &[
            (15.0, 28.0),
            (49.0, 28.0),
            (52.0, 37.0),
            (32.0, 54.0),
            (12.0, 37.0),
        ];
        let facet: &[(f32, f32)] = &[(32.0, 28.0), (49.0, 28.0), (52.0, 37.0), (32.0, 54.0)];
        let keyhole: &[(f32, f32)] = &[
            (32.0, 34.0),
            (36.0, 39.0),
            (33.0, 47.0),
            (31.0, 47.0),
            (28.0, 39.0),
        ];

        if point_in_poly(x, y, shackle) {
            r = 6.0;
            g = 182.0;
            b = 212.0;
        }
        if point_in_poly(x, y, body) {
            let t = ((x - 16.0) / 32.0 * 0.5 + (y - 12.0) / 42.0 * 0.5).clamp(0.0, 1.0);
            r = lerp(16.0, 6.0, t);
            g = lerp(185.0, 182.0, t);
            b = lerp(129.0, 212.0, t);
            if point_in_poly(x, y, facet) {
                r = lerp(r, 52.0, 0.22);
                g = lerp(g, 211.0, 0.22);
                b = lerp(b, 153.0, 0.22);
            }
            if point_in_poly(x, y, keyhole) {
                r = 0.0;
                g = 0.0;
                b = 0.0;
            }
        }
    }

    (r, g, b, 255.0)
}

fn lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t
}

fn inside_rounded_rect(x: f32, y: f32, w: f32, h: f32, r: f32) -> bool {
    if x < 0.0 || y < 0.0 || x > w || y > h {
        return false;
    }
    let cx = if x < r {
        r - x
    } else if x > w - r {
        x - (w - r)
    } else {
        0.0
    };
    let cy = if y < r {
        r - y
    } else if y > h - r {
        y - (h - r)
    } else {
        0.0
    };
    cx * cx + cy * cy <= r * r
}

fn point_in_poly(x: f32, y: f32, poly: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        let intersect = ((yi > y) != (yj > y))
            && (x < (xj - xi) * (y - yi) / ((yj - yi) + 1e-7) + xi);
        if intersect {
            inside = !inside;
        }
        j = i;
    }
    inside
}

fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(((width * 4 + 1) * height) as usize);
    let stride = (width * 4) as usize;
    for y in 0..height as usize {
        raw.push(0); // filter type 0
        raw.extend_from_slice(&rgba[y * stride..(y + 1) * stride]);
    }

    let mut zlib = Vec::new();
    zlib.push(0x78);
    zlib.push(0x01);
    let mut pos = 0usize;
    while pos < raw.len() {
        let chunk_len = (raw.len() - pos).min(65535);
        let is_final = pos + chunk_len == raw.len();
        zlib.push(if is_final { 1 } else { 0 });
        let len_u16 = chunk_len as u16;
        zlib.extend_from_slice(&len_u16.to_le_bytes());
        zlib.extend_from_slice(&(!len_u16).to_le_bytes());
        zlib.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace

    let mut png = Vec::new();
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &zlib);
    write_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn write_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(tag);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
}

fn adler32(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}
