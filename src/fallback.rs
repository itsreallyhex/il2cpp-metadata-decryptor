//! Generic attacks for metadata protections that don't use a custom native loader.
//!
//! A valid metadata file starts with the magic 0xFAB11BAF, a small version number and a
//! header whose (offset, size) entries all lie inside the file. That is enough known
//! plaintext to recover most simple schemes automatically:
//!   * junk prepended before the real file,
//!   * a static XOR key of any length (known-plaintext + column statistics),
//!   * AES (ECB / CBC / CTR) with the key hidden somewhere in the app's libraries.
//! Every result is only accepted if the decrypted header is self-consistent.

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

pub const SANITY: u32 = 0xFAB1_1BAF;

fn u32le(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) }

/// Is `b` (at least the header; `total` is the full file length) a believable metadata file?
pub fn plausible(b: &[u8], total: usize) -> bool {
    if b.len() < 16 || u32le(b, 0) != SANITY { return false; }
    let ver = u32le(b, 4) as i32;
    if !(16..=200).contains(&ver) { return false; }
    let first = u32le(b, 8) as usize;
    let (stride, hdr_max) = if ver >= 38 { (12usize, 8 + 12 * 60) } else { (8usize, 4096) };
    if first < 8 + stride * 10 || first > hdr_max || (first - 8) % stride != 0 || first > b.len() { return false; }
    let n = (first - 8) / stride;
    let mut max_end = 0usize;
    for i in 0..n {
        let o = u32le(b, 8 + stride * i) as usize;
        let s = u32le(b, 12 + stride * i) as usize;
        let Some(e) = o.checked_add(s) else { return false };
        if e > total { return false; }
        max_end = max_end.max(e);
    }
    max_end + 64 >= total
}

/// Stricter: table 0 starts right after the header and every table follows the previous one.
fn tiles(b: &[u8]) -> bool {
    if b.len() < 16 { return false; }
    let ver = u32le(b, 4) as i32;
    let stride = if ver >= 38 { 12usize } else { 8usize };
    let first = u32le(b, 8) as usize;
    if first < 8 + stride || first > b.len() || (first - 8) % stride != 0 { return false; }
    let n = (first - 8) / stride;
    let mut prev_end = first as u64;
    for i in 0..n {
        let o = u32le(b, 8 + stride * i) as u64;
        let sz = u32le(b, 12 + stride * i) as u64;
        if o < prev_end || o - prev_end > 7 { return false; }
        prev_end = o + sz;
    }
    true
}

/// Cheap first-block test used while hunting keys: magic, sane version, sane first offset.
fn head_ok(p: &[u8]) -> bool {
    if p.len() < 12 || u32le(p, 0) != SANITY { return false; }
    let ver = u32le(p, 4) as i32;
    if !(16..=200).contains(&ver) { return false; }
    let first = u32le(p, 8);
    (100..=4096).contains(&first)
}

// ------------------------------------------------------------ prepended junk

fn prepended(enc: &[u8]) -> Option<(Vec<u8>, String)> {
    let m = SANITY.to_le_bytes();
    let lim = enc.len().min(1 << 20);
    let mut i = 1;
    while i + 4 <= lim {
        if enc[i..i + 4] == m {
            let rest = &enc[i..];
            if plausible(&rest[..rest.len().min(8192)], rest.len()) {
                return Some((rest.to_vec(), format!("extra {i} bytes before the real file")));
            }
        }
        i += 1;
    }
    None
}

// -------------------------------------------------------------- repeating XOR

/// Byte distribution of real metadata (parts per million), used to score XOR key guesses.
const HIST: [u32; 256] = [
255953,31522,11617,9203,12376,5380,13666,3408,22050,3941,3190,2841,3767,2696,3547,2353,3619,2080,1662,2295,2308,1695,1616,3117,3151,2023,2602,2010,4219,1969,2677,1877,10923,2286,1591,2358,1193,1318,1032,1704,1274,3450,979,1540,1280,1286,4828,1402,2216,2091,1956,2434,1773,1659,1675,1529,1584,1488,1267,1011,1422,1062,1364,1011,1053,3365,2430,4053,3006,3703,2977,2478,1481,3629,841,1462,2316,2629,1779,2913,3259,929,3466,4320,3400,2853,1527,1641,1071,807,849,834,2006,699,734,5340,13738,16355,3405,8495,9730,30645,3356,6094,4573,16640,1142,3315,10510,7092,17047,14395,6107,1246,15092,13485,21599,7058,3015,1871,2508,5275,1152,1233,1158,3443,666,690,1222,1689,707,1242,728,2658,3040,734,918,1172,608,643,830,801,676,1122,625,1195,744,944,600,929,2035,800,1456,766,568,789,694,762,939,699,653,1010,3148,877,631,740,1060,1035,810,731,609,857,873,985,586,756,812,903,639,732,589,715,635,604,654,1162,609,674,584,620,1618,702,3765,712,603,679,789,596,1641,631,707,867,568,582,536,867,564,623,799,655,587,586,597,642,672,594,699,683,657,573,541,644,539,567,827,927,590,833,786,653,928,627,560,716,1359,661,2478,619,543,631,593,789,1408,667,564,646,599,651,606,641,690,682,570,662,568,73688
];


fn xor_with(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter().enumerate().map(|(i, b)| b ^ key[i % key.len()]).collect()
}

fn try_key(enc: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    if key.iter().all(|&k| k == 0) { return None; }
    let head = xor_with(&enc[..enc.len().min(8192)], key);
    if !plausible(&head, enc.len()) { return None; }
    let out = xor_with(enc, key);
    if plausible(&out[..out.len().min(8192)], out.len()) { Some(out) } else { None }
}

fn xor_attack(enc: &[u8]) -> Option<(Vec<u8>, String)> {
    let magic = SANITY.to_le_bytes();
    if enc.len() < 64 { return None; }
    // short keys: fully determined by the magic (+ the version for keys of 5..8 bytes)
    for l in 1..=4usize {
        let key: Vec<u8> = (0..l).map(|i| enc[i] ^ magic[i]).collect();
        if let Some(o) = try_key(enc, &key) { return Some((o, format!("XOR with a {l}-byte key"))); }
    }
    for l in 5..=8usize {
        for ver in 16..=130u32 {
            let mut plain = [0u8; 8];
            plain[..4].copy_from_slice(&magic);
            plain[4..].copy_from_slice(&ver.to_le_bytes());
            let key: Vec<u8> = (0..l).map(|i| enc[i] ^ plain[i]).collect();
            if let Some(o) = try_key(enc, &key) { return Some((o, format!("XOR with a {l}-byte key"))); }
        }
    }
    // long keys: per column, pick the key byte that makes the column look most like real
    // metadata. Statistics come from samples spread over the whole file.
    let logp: Vec<f64> = HIST.iter().map(|&h| (h as f64 / 1e6).ln()).collect();
    let mut sample: Vec<(usize, &[u8])> = Vec::new();
    let nchunks = 8usize;
    let clen = (512 * 1024).min(enc.len() / nchunks).max(1);
    for c in 0..nchunks {
        let st = if enc.len() > clen { c * (enc.len() - clen) / (nchunks - 1) } else { 0 };
        sample.push((st, &enc[st..(st + clen).min(enc.len())]));
    }
    let estimate = |l: usize, parts: &[(usize, &[u8])]| -> Vec<u8> {
        let mut cnt = vec![[0u32; 256]; l];
        for &(st, d) in parts {
            let mut col = st % l;
            for &b in d { cnt[col][b as usize] += 1; col += 1; if col == l { col = 0; } }
        }
        let mut key = vec![0u8; l];
        for j in 0..l {
            // the key byte is almost always one of the commonest ciphertext bytes (plaintext 0x00 dominates)
            let mut idx: Vec<usize> = (0..256).collect();
            idx.sort_by_key(|&x| std::cmp::Reverse(cnt[j][x]));
            let mut best = (f64::MIN, 0u8);
            for &kb in idx.iter().take(6) {
                let mut sc = 0.0;
                for x in 0..256usize { if cnt[j][x] > 0 { sc += cnt[j][x] as f64 * logp[x ^ kb]; } }
                if sc > best.0 { best = (sc, kb as u8); }
            }
            key[j] = best.1;
        }
        for i in 0..4.min(l) { key[i] = enc[i] ^ magic[i]; }
        key
    };
    for l in 9..=400usize {
        let key = estimate(l, &sample);
        if try_key(enc, &key).is_some() {
            // refine with the whole file, now that the key length is known
            let all = [(0usize, enc)];
            let key2 = estimate(l, &all);
            if let Some(o) = try_key(enc, &key2) { return Some((o, format!("XOR with a {l}-byte key"))); }
            if let Some(o) = try_key(enc, &key) { return Some((o, format!("XOR with a {l}-byte key"))); }
        }
    }
    None
}

// ------------------------------------------------------------------------ AES

#[derive(Clone, Copy, Debug)]
enum Mode { Ecb, CbcKeyIv, CbcPrefixIv, CtrZero, CbcUnknownIv }

enum AesAny { A128(Aes128), A256(Aes256) }

impl AesAny {
    fn new(key: &[u8]) -> Self {
        if key.len() == 16 { AesAny::A128(Aes128::new(GenericArray::from_slice(key))) } else { AesAny::A256(Aes256::new(GenericArray::from_slice(key))) }
    }
    fn dec(&self, b: &mut [u8; 16]) {
        let mut g = GenericArray::clone_from_slice(b);
        match self { AesAny::A128(c) => c.decrypt_block(&mut g), AesAny::A256(c) => c.decrypt_block(&mut g) }
        b.copy_from_slice(&g);
    }
    fn enc(&self, b: &mut [u8; 16]) {
        let mut g = GenericArray::clone_from_slice(b);
        match self { AesAny::A128(c) => c.encrypt_block(&mut g), AesAny::A256(c) => c.encrypt_block(&mut g) }
        b.copy_from_slice(&g);
    }
}

fn blk(d: &[u8], o: usize) -> [u8; 16] {
    let mut a = [0u8; 16];
    a.copy_from_slice(&d[o..o + 16]);
    a
}

/// First-block test for every mode.
fn first_block_modes(c: &AesAny, key: &[u8], enc: &[u8]) -> Option<Mode> {
    let c0 = blk(enc, 0);
    let mut p = c0;
    c.dec(&mut p);
    if head_ok(&p) { return Some(Mode::Ecb); }
    let mut q = p;
    for i in 0..16 { q[i] ^= key[i % key.len()]; }
    if head_ok(&q) { return Some(Mode::CbcKeyIv); }
    if enc.len() >= 32 {
        let mut p1 = blk(enc, 16);
        c.dec(&mut p1);
        for i in 0..16 { p1[i] ^= c0[i]; }
        if head_ok(&p1) { return Some(Mode::CbcPrefixIv); }
    }
    let mut ks = [0u8; 16];
    c.enc(&mut ks);
    let mut x = c0;
    for i in 0..16 { x[i] ^= ks[i]; }
    if head_ok(&x) { return Some(Mode::CtrZero); }
    // CBC with an IV we don't know: the second block still decrypts without it, and must hold header numbers
    if enc.len() >= 32 {
        let mut p1 = blk(enc, 16);
        c.dec(&mut p1);
        for i in 0..16 { p1[i] ^= c0[i]; }
        let w: Vec<u32> = (0..4).map(|i| u32le(&p1, i * 4)).collect();
        let total = enc.len() as u32;
        if w.iter().all(|&v| v <= total) && w.iter().filter(|&&v| v >= 100).count() >= 2 { return Some(Mode::CbcUnknownIv); }
    }
    None
}

/// Recover the IV of a CBC file from the known header layout (magic, version, header size, table 0 size).
fn recover_iv(c: &AesAny, enc: &[u8]) -> Option<[u8; 16]> {
    let c0 = blk(enc, 0);
    let mut d0 = c0;
    c.dec(&mut d0);
    let mut p1 = blk(enc, 16);
    c.dec(&mut p1);
    for i in 0..16 { p1[i] ^= c0[i]; }
    let w: Vec<u32> = (0..4).map(|i| u32le(&p1, i * 4)).collect();
    let magic = SANITY.to_le_bytes();
    // (metadata version, header entry size, number of tables), most common first
    const KNOWN: [(u32, u32, u32); 15] = [
        (31, 8, 31), (30, 8, 31), (29, 8, 31), (35, 8, 31), (33, 8, 31),
        (39, 12, 31), (38, 12, 31), (107, 12, 32), (106, 12, 32), (105, 12, 32), (104, 12, 32),
        (108, 12, 41), (109, 12, 41), (110, 12, 43), (111, 12, 44),
    ];
    for (ver, stride, n) in KNOWN {
        let off1 = if stride == 8 { w[0] } else { w[1] };
        let first = 8 + stride * n;
        for pad in 0..=3u32 {
            let size0 = off1.wrapping_sub(first).wrapping_sub(pad);
            let mut p0 = [0u8; 16];
            p0[..4].copy_from_slice(&magic);
            p0[4..8].copy_from_slice(&ver.to_le_bytes());
            p0[8..12].copy_from_slice(&first.to_le_bytes());
            p0[12..].copy_from_slice(&size0.to_le_bytes());
            let mut iv = [0u8; 16];
            for i in 0..16 { iv[i] = d0[i] ^ p0[i]; }
            let head = cbc_decrypt(c, &enc[..enc.len().min(8192)], iv);
            if plausible(&head, enc.len()) && tiles(&head) { return Some(iv); }
        }
    }
    None
}

fn cbc_decrypt(c: &AesAny, data: &[u8], iv: [u8; 16]) -> Vec<u8> {
    let mut out = data.to_vec();
    let whole = out.len() / 16 * 16;
    let mut prev = iv;
    for ch in out[..whole].chunks_exact_mut(16) {
        let mut b = [0u8; 16];
        b.copy_from_slice(ch);
        let cur = b;
        c.dec(&mut b);
        for i in 0..16 { b[i] ^= prev[i]; }
        ch.copy_from_slice(&b);
        prev = cur;
    }
    out
}

fn strip_pkcs7(mut v: Vec<u8>) -> Vec<u8> {
    if let Some(&p) = v.last() {
        let p = p as usize;
        if (1..=16).contains(&p) && v.len() >= p && v[v.len() - p..].iter().all(|&b| b as usize == p) {
            v.truncate(v.len() - p);
        }
    }
    v
}

fn full_decrypt(c: &AesAny, key: &[u8], enc: &[u8], mode: Mode) -> Option<Vec<u8>> {
    if let Mode::CbcUnknownIv = mode {
        let iv = recover_iv(c, enc)?;
        return Some(cbc_decrypt(c, enc, iv));
    }
    let (iv, data): (Option<[u8; 16]>, &[u8]) = match mode {
        Mode::CbcPrefixIv => (Some(blk(enc, 0)), &enc[16..]),
        Mode::CbcKeyIv => {
            let mut iv = [0u8; 16];
            for i in 0..16 { iv[i] = key[i % key.len()]; }
            (Some(iv), enc)
        }
        _ => (Some([0u8; 16]), enc),
    };
    let mut out = data.to_vec();
    let whole = out.len() / 16 * 16;
    match mode {
        Mode::Ecb => {
            for ch in out[..whole].chunks_exact_mut(16) {
                let mut b = [0u8; 16]; b.copy_from_slice(ch); c.dec(&mut b); ch.copy_from_slice(&b);
            }
        }
        Mode::CbcUnknownIv => {}
        Mode::CbcKeyIv | Mode::CbcPrefixIv => {
            let mut prev = iv.unwrap();
            for ch in out[..whole].chunks_exact_mut(16) {
                let mut b = [0u8; 16]; b.copy_from_slice(ch);
                let cur = b;
                c.dec(&mut b);
                for i in 0..16 { b[i] ^= prev[i]; }
                ch.copy_from_slice(&b);
                prev = cur;
            }
        }
        Mode::CtrZero => {
            let mut ctr: u128 = 0;
            for ch in out.chunks_mut(16) {
                let mut ks = ctr.to_be_bytes();
                c.enc(&mut ks);
                for (i, b) in ch.iter_mut().enumerate() { *b ^= ks[i]; }
                ctr += 1;
            }
        }
    }
    Some(out)
}

fn aes_hunt(enc: &[u8], blobs: &[(String, Vec<u8>)], pass: usize, prog: &dyn Fn(f32, &str)) -> Option<(Vec<u8>, String)> {
    if enc.len() < 48 { return None; }
    let found: Mutex<Option<(Vec<u8>, String)>> = Mutex::new(None);
    let stop = AtomicBool::new(false);
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(16);
    let total: usize = blobs.iter().map(|b| b.1.len()).sum();
    let mut done = 0usize;
    for (name, blob) in blobs {
        if blob.len() < 32 { continue; }
        let chunk = (blob.len() / threads).max(1 << 16);
        let (found_r, stop_r) = (&found, &stop);
        let work = move |start: usize, end: usize| {
                    let (found, stop) = (found_r, stop_r);
                    for i in start..end {
                        // pass 0: 4-byte aligned keys (the common case); pass 1: the rest
                        if (i % 4 == 0) == (pass == 1) { continue; }
                        if i % 4096 == 0 && stop.load(Ordering::Relaxed) { return; }
                        for kl in [16usize, 32] {
                            if i + kl > blob.len() { continue; }
                            let key = &blob[i..i + kl];
                            let mut seen = [false; 256];
                            let mut distinct = 0;
                            for &b in key { if !seen[b as usize] { seen[b as usize] = true; distinct += 1; } }
                            if distinct < if kl == 16 { 10 } else { 16 } { continue; }
                            let c = AesAny::new(key);
                            let Some(mode) = first_block_modes(&c, key, enc) else { continue };
                            let Some(out) = full_decrypt(&c, key, enc, mode) else { continue };
                            for cand in [strip_pkcs7(out.clone()), out] {
                                if plausible(&cand[..cand.len().min(8192)], cand.len()) {
                                    stop.store(true, Ordering::Relaxed);
                                    let mut g = found.lock().unwrap();
                                    if g.is_none() {
                                        *g = Some((cand, format!("AES-{} ({:?}) with the key found in {name}", kl * 8, mode)));
                                    }
                                    return;
                                }
                            }
                        }
                    }
        };
        // WebAssembly has no threads: scan the blob in place.
        #[cfg(target_arch = "wasm32")]
        { let _ = chunk; work(0, blob.len()); }
        #[cfg(not(target_arch = "wasm32"))]
        std::thread::scope(|s| {
            let mut start = 0;
            while start < blob.len() {
                let end = (start + chunk).min(blob.len());
                s.spawn(move || work(start, end));
                start = end;
            }
        });
        done += blob.len();
        prog(done as f32 / total.max(1) as f32, name);
        if stop.load(Ordering::Relaxed) { break; }
    }
    found.into_inner().unwrap()
}

/// Try every generic method. `blobs` are the app's native libraries / dex files (key hiding places).
pub fn attack(enc: &[u8], blobs: &[(String, Vec<u8>)], prog: &dyn Fn(f32, &str)) -> Option<(Vec<u8>, String)> {
    prog(0.0, "Looking for extra bytes before the file");
    if let Some(r) = prepended(enc) { return Some(r); }
    prog(0.0, "Trying XOR keys");
    if let Some(r) = xor_attack(enc) { return Some(r); }
    prog(0.0, "Searching the app for an AES key");
    aes_hunt(enc, blobs, 0, &|f, t| prog(f * 0.5, t)).or_else(|| aes_hunt(enc, blobs, 1, &|f, t| prog(0.5 + f * 0.5, t)))
}
