//! The decryptor, string editor and re-encryptor compiled to WebAssembly.
//! The engine is the same source as the desktop app (`../src`).

#[path = "../../src/engine.rs"]
pub mod engine;
#[path = "../../src/fallback.rs"]
pub mod fallback;
#[path = "../../src/strings.rs"]
pub mod strings;

use engine::{Analysis, Scheme};
use std::cell::RefCell;
use wasm_bindgen::prelude::*;

thread_local! {
    static STATE: RefCell<Option<Analysis>> = const { RefCell::new(None) };
}

fn info(a: &Analysis) -> serde_json::Value {
    let version = i32::from_le_bytes(a.standard[4..8].try_into().unwrap());
    let (scheme, how) = match &a.scheme {
        Scheme::Plain => ("plain", "The metadata wasn't encrypted.".to_string()),
        Scheme::Native(m) => ("native", format!("Decrypted with the keys read from libil2cpp.so ({} tables, {} encrypted).", m.tables.len(), m.tables.iter().filter(|t| t.key.is_some()).count())),
        Scheme::Fallback(h) => ("fallback", format!("Decrypted by a generic attack: {h}.")),
    };
    let strings = strings::read(&a.standard).map(|v| v.len() as i64).unwrap_or(-1);
    let how = if a.gmw.is_some() {
        let rest: String = how.chars().enumerate().map(|(i, c)| if i == 0 { c.to_ascii_lowercase() } else { c }).collect();
        format!("Unwrapped the GillaMetaWrap (GMW1) container, then {rest}")
    } else {
        how
    };
    serde_json::json!({
        "version": version,
        "unity": a.unity,
        "scheme": scheme,
        "how": how,
        "wrapped": a.gmw.is_some(),
        "size": a.standard.len(),
        "encryptedSize": a.encrypted.len(),
        "strings": strings,
        "canReencrypt": !matches!(a.scheme, Scheme::Fallback(_)),
    })
}

/// Opens an APK (its bytes) and decrypts its metadata. `progress(step, fraction, text)`.
#[wasm_bindgen]
pub fn open_apk(apk: &[u8], progress: &js_sys::Function) -> Result<String, String> {
    let prog = |s: usize, f: f32, t: &str| {
        let _ = progress.call3(&JsValue::NULL, &JsValue::from(s as u32), &JsValue::from(f), &JsValue::from_str(t));
    };
    let a = engine::analyze(std::io::Cursor::new(apk), &prog)?;
    let i = info(&a).to_string();
    STATE.with(|s| *s.borrow_mut() = Some(a));
    Ok(i)
}

/// The decrypted, standard global-metadata.dat.
#[wasm_bindgen]
pub fn decrypted() -> Vec<u8> {
    STATE.with(|s| s.borrow().as_ref().map(|a| a.standard.clone()).unwrap_or_default())
}

/// String literals as a JSON array of strings (invalid UTF-8 is shown with U+FFFD and
/// such strings are flagged in the second array so the page can keep them read-only).
#[wasm_bindgen]
pub fn strings_json() -> Result<String, String> {
    STATE.with(|s| {
        let b = s.borrow();
        let a = b.as_ref().ok_or("Open an APK first.")?;
        let lits = strings::read(&a.standard)?;
        let mut text = Vec::with_capacity(lits.len());
        let mut binary = Vec::new();
        for (i, l) in lits.iter().enumerate() {
            match std::str::from_utf8(l) {
                Ok(t) => text.push(t.to_string()),
                Err(_) => { text.push(String::from_utf8_lossy(l).into_owned()); binary.push(i); }
            }
        }
        Ok(serde_json::json!({ "strings": text, "binary": binary }).to_string())
    })
}

#[wasm_bindgen]
pub struct Built {
    standard: Vec<u8>,
    encrypted: Vec<u8>,
    report: String,
}

#[wasm_bindgen]
impl Built {
    pub fn standard(&self) -> Vec<u8> { self.standard.clone() }
    pub fn encrypted(&self) -> Vec<u8> { self.encrypted.clone() }
    pub fn report(&self) -> String { self.report.clone() }
}

/// Applies edits (JSON object {"index": "new text"}) and re-encrypts.
/// Every result is checked: the strings are read back from the new standard file, and
/// the re-encrypted file is decrypted again and compared with it byte for byte.
#[wasm_bindgen]
pub fn build(edits_json: &str) -> Result<Built, String> {
    let edits: serde_json::Map<String, serde_json::Value> = serde_json::from_str(edits_json).map_err(|e| e.to_string())?;
    STATE.with(|s| {
        let b = s.borrow();
        let a = b.as_ref().ok_or("Open an APK first.")?;
        let mut lits = strings::read(&a.standard)?;
        let mut want: Vec<(usize, Vec<u8>)> = Vec::new();
        for (k, v) in &edits {
            let i: usize = k.parse().map_err(|_| "Bad string index.")?;
            let t = v.as_str().ok_or("Bad string value.")?;
            if i >= lits.len() { return Err(format!("String #{i} doesn't exist.")); }
            lits[i] = t.as_bytes().to_vec();
            want.push((i, lits[i].clone()));
        }
        let standard = if want.is_empty() { a.standard.clone() } else { strings::rebuild(&a.standard, &lits)? };
        let check = strings::read(&standard)?;
        if check != lits { return Err("The rebuilt string table didn't read back the same.".into()); }
        let (encrypted, how) = match &a.scheme {
            Scheme::Plain => (standard.clone(), "The game's metadata is plain, so the edited file is plain too."),
            Scheme::Native(m) => {
                let enc = engine::reencrypt(&a.encrypted, m, &standard)?;
                if want.is_empty() && enc != a.encrypted {
                    return Err("Re-encrypting the unedited file didn't give back the original.".into());
                }
                let back = engine::redecrypt(&enc, m)?;
                if back != standard {
                    return Err("The re-encrypted file didn't decrypt back to the edited one.".into());
                }
                (enc, "Re-encrypted with the game's own keys and checked by decrypting it again.")
            }
            Scheme::Fallback(_) => return Err("This APK was decrypted by a generic attack, which can't be reversed. Download the decrypted file instead.".into()),
        };
        let inner_grew: i64 = encrypted.len() as i64 - a.encrypted.len() as i64;
        // If the APK wrapped the metadata in a GMW1 container, wrap the (re-encrypted) inner
        // bytes back up so the downloaded file drops straight into the sealed APK. Verify by
        // unwrapping it again with the same key.
        let (encrypted, how) = match &a.gmw {
            Some(g) => {
                let wrapped = engine::gmw::wrap(&encrypted, g)?;
                let back = engine::gmw::unwrap_with(&wrapped, g)?;
                if back != encrypted {
                    return Err("The re-wrapped GMW1 file didn't unwrap back to the inner metadata.".into());
                }
                (wrapped, "Inner metadata re-encrypted, then re-wrapped in the GMW1 container (checked by unwrapping it again).")
            }
            None => (encrypted, how),
        };
        let grew: i64 = encrypted.len() as i64 - a.encrypted.len() as i64;
        let report = serde_json::json!({ "edited": want.len(), "how": how, "sizeChange": grew, "innerSizeChange": inner_grew, "wrapped": a.gmw.is_some() }).to_string();
        Ok(Built { standard, encrypted, report })
    })
}
