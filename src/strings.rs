//! String literals of a standard global-metadata.dat: reading and rewriting.
//!
//! Table 0 is the literal index, table 1 the literal bytes (UTF-8). The index format
//! depends on the metadata version:
//!   * up to 31: 8-byte entries {length, dataIndex}
//!   * 32 to 34: 4-byte entries {dataIndex}, each literal ends with a NUL
//!   * 35 and later: 4-byte entries {dataIndex}; a literal runs up to the next one
//! Literals can change length: the two tables are rebuilt and every table after them
//! moves, with the header offsets rewritten to match.

use crate::engine::std_table;

fn u32at(b: &[u8], o: usize) -> usize { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as usize }

fn version(std: &[u8]) -> Result<i32, String> {
    if std.len() < 8 || std[..4] != [0xAF, 0x1B, 0xB1, 0xFA] {
        return Err("Not a standard global-metadata.dat.".into());
    }
    Ok(i32::from_le_bytes(std[4..8].try_into().unwrap()))
}

/// All string literals, in index order.
pub fn read(std: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let v = version(std)?;
    let (io, is) = std_table(std, 0).ok_or("Metadata header looks wrong.")?;
    let (d_o, ds) = std_table(std, 1).ok_or("Metadata header looks wrong.")?;
    let idx = &std[io..io + is];
    let data = &std[d_o..d_o + ds];
    let bad = || "The string literal table doesn't look like this metadata version.".to_string();
    let mut out = Vec::new();
    if v <= 31 {
        if is % 8 != 0 { return Err(bad()); }
        for e in idx.chunks_exact(8) {
            let (len, at) = (u32at(e, 0), u32at(e, 4));
            if at + len > ds { return Err(bad()); }
            out.push(data[at..at + len].to_vec());
        }
    } else {
        if is % 4 != 0 { return Err(bad()); }
        let starts: Vec<usize> = idx.chunks_exact(4).map(|e| u32at(e, 0)).collect();
        for (i, &at) in starts.iter().enumerate() {
            if at > ds { return Err(bad()); }
            if v <= 34 {
                let end = data[at..].iter().position(|&b| b == 0).ok_or_else(bad)?;
                out.push(data[at..at + end].to_vec());
            } else {
                let end = starts.get(i + 1).copied().unwrap_or(ds);
                if end < at { return Err(bad()); }
                out.push(data[at..end].to_vec());
            }
        }
    }
    Ok(out)
}

/// A new standard file with `lits` as its string literals (same count as before).
pub fn rebuild(std: &[u8], lits: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    let v = version(std)?;
    let old = read(std)?;
    if old.len() != lits.len() { return Err("The number of strings changed.".into()); }
    let mut idx = Vec::with_capacity(lits.len() * 8);
    let mut data = Vec::new();
    for l in lits {
        if v <= 34 && v >= 32 && l.contains(&0) { return Err("A string can't contain a NUL character in this version.".into()); }
        let at = data.len() as u32;
        if v <= 31 { idx.extend_from_slice(&(l.len() as u32).to_le_bytes()); }
        idx.extend_from_slice(&at.to_le_bytes());
        data.extend_from_slice(l);
        if (32..=34).contains(&v) { data.push(0); }
    }
    // table count: header ends where the first table starts
    let classic = v < 38;
    let stride = if classic { 8 } else { 12 };
    let mut first = std_table(std, 0).ok_or("Metadata header looks wrong.")?.0;
    let mut i = 1;
    while 8 + stride * (i + 1) <= first {
        if let Some((o, _)) = std_table(std, i) { first = first.min(o); }
        i += 1;
    }
    let ntab = (first - 8) / stride;
    let mut out = std[..8 + stride * ntab].to_vec();
    for i in 0..ntab {
        let (o, s) = std_table(std, i).ok_or("Metadata header looks wrong.")?;
        let body: &[u8] = match i { 0 => &idx, 1 => &data, _ => &std[o..o + s] };
        while out.len() % 4 != 0 { out.push(0); }
        let at = out.len() as u32;
        out.extend_from_slice(body);
        let p = 8 + stride * i;
        out[p..p + 4].copy_from_slice(&at.to_le_bytes());
        out[p + 4..p + 8].copy_from_slice(&(body.len() as u32).to_le_bytes());
    }
    Ok(out)
}
