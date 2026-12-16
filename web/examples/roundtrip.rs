//! Native test of the web engine: roundtrip <apk> <out folder> [find] [replacement]
//! Decrypts, checks that re-encrypting the unedited file gives the original back,
//! then edits one literal (by default the first one, made longer) and checks the
//! re-encrypted file decrypts to the edited one. Writes the files to <out folder>.
use metadata_decryptor_web::{engine, strings};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let apk = std::fs::read(&a[1]).expect("read apk");
    let out = std::path::Path::new(&a[2]);
    std::fs::create_dir_all(out).unwrap();
    let t = std::time::Instant::now();
    let an = engine::analyze(std::io::Cursor::new(&apk[..]), &|_, _, m| eprintln!("  {m}")).expect("analyze");
    println!("decrypted in {:?}, {} bytes, unity {:?}, gmw-wrapped {}", t.elapsed(), an.standard.len(), an.unity, an.gmw.is_some());
    if let Some(g) = &an.gmw {
        // the inner bytes wrapped back up must unwrap to exactly the inner bytes
        let rewrapped = engine::gmw::wrap(&an.encrypted, g).unwrap();
        let back = engine::gmw::unwrap_with(&rewrapped, g).unwrap();
        println!("GMW1 unedited re-wrap round-trips: {}", back == an.encrypted);
    }
    let native = match &an.scheme { engine::Scheme::Native(m) => Some(m), _ => { println!("plain or fallback scheme: string test only"); None } };
    if let Some(m) = native {
        let same = engine::reencrypt(&an.encrypted, m, &an.standard).unwrap();
        println!("unedited re-encrypt identical to original: {}", same == an.encrypted);
    }
    let mut lits = strings::read(&an.standard).unwrap();
    println!("{} literals", lits.len());
    let (idx, new) = if a.len() >= 5 {
        let f = a[3].as_bytes();
        let i = lits.iter().position(|l| l.windows(f.len()).any(|w| w == f)).expect("find not found");
        (i, a[4].as_bytes().to_vec())
    } else {
        (0, [lits[0].clone(), b" (edited by the web tool, longer now)".to_vec()].concat())
    };
    println!("editing #{idx}: {:?} -> {:?}", String::from_utf8_lossy(&lits[idx]), String::from_utf8_lossy(&new));
    lits[idx] = new;
    let std2 = strings::rebuild(&an.standard, &lits).unwrap();
    assert_eq!(strings::read(&std2).unwrap(), lits);
    println!("rebuilt string table reads back: ok ({} -> {} bytes)", an.standard.len(), std2.len());
    std::fs::write(out.join("original.dec.dat"), &an.standard).unwrap();
    std::fs::write(out.join("edited.dec.dat"), &std2).unwrap();
    if let Some(m) = native {
        let enc2 = engine::reencrypt(&an.encrypted, m, &std2).unwrap();
        let back = engine::redecrypt(&enc2, m).unwrap();
        println!("edited re-encrypt decrypts back identical: {}", back == std2);
        std::fs::write(out.join("edited.enc.dat"), &enc2).unwrap();
    }
}
