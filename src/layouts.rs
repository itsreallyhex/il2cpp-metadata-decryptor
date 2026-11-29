//! Turns Il2CppDumper output (dump.cs, il2cpp.h, script.json) into compact inputs for the
//! Ghidra script: the game's method addresses and the struct layouts its code touches.
//! Field offsets come from dump.cs wherever the type is listed there, because il2cpp.h knows
//! nothing about explicit layout or packing; plain C layout rules are only the fallback.

use regex::Regex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::Path;
use std::rc::Rc;

/// (offset, type, pointer depth, array length, field name, size)
type Member = (i64, Rc<str>, u32, u32, Rc<str>, i64);

fn prim(t: &str) -> Option<(i64, i64)> {
    Some(match t {
        "void" => (0, 1),
        "bool" | "char" | "int8_t" | "uint8_t" => (1, 1),
        "int16_t" | "uint16_t" => (2, 2),
        "int32_t" | "uint32_t" | "float" | "int" | "il2cpp_array_lower_bound_t" => (4, 4),
        "int64_t" | "uint64_t" | "double" | "intptr_t" | "uintptr_t" | "size_t" | "il2cpp_array_size_t"
        | "Il2CppMethodPointer" | "InvokerMethod" | "Il2CppMetadataTypeHandle"
        | "Il2CppMetadataGenericContainerHandle" | "Il2CppMetadataMethodDefinitionHandle" | "Il2CppRGCTXData" => (8, 8),
        _ => return None,
    })
}

/// Il2CppClass as laid out by Unity 6000.5 (metadata v104+). Il2CppDumper still writes the older
/// layout into il2cpp.h; these offsets were read off compiled code.
const CLASS_FIX: [(i64, &str, u32, &str, i64); 7] = [
    (0x98, "Il2CppRuntimeInterfaceOffsetPair", 1, "interfaceOffsets", 8),
    (0xa0, "void", 1, "static_fields", 8),
    (0xa8, "void", 1, "rgctx_data", 8),
    (0xb0, "Il2CppClass", 2, "typeHierarchy", 8),
    (0xe4, "uint32_t", 0, "cctor_finished_or_no_cctor", 4),
    (0x12e, "uint16_t", 0, "interface_offsets_count", 2),
    (0x130, "uint8_t", 0, "typeHierarchyDepth", 1),
];

// ---- dump.cs ------------------------------------------------------------------------------

/// One type of dump.cs: everything between two "// Namespace:" lines.
pub struct Block<'a> {
    pub ns: &'a str,
    pub body: &'a str,
    /// "class", "struct", "enum" or "interface"
    pub kind: &'a str,
    /// name as printed, e.g. `Outer.Inner<T>`
    pub name: &'a str,
    pub tdi: u32,
}

pub struct Dump<'a> {
    pub blocks: Vec<Block<'a>>,
    /// (first TypeDefIndex, image name), sorted
    pub images: Vec<(u32, &'a str)>,
}

pub fn head_re() -> Regex {
    Regex::new(r"(?m)(?:^|\s)(class|struct|enum|interface) (.+?)(?: : .*)? // TypeDefIndex: (\d+)$").unwrap()
}

pub fn parse_dump(src: &str) -> Dump<'_> {
    let head = head_re();
    let mut images = Vec::new();
    let first_ns = src.find("\n// Namespace: ").unwrap_or(src.len());
    for line in src[..first_ns].lines() {
        // "// Image 3: Name.dll - 7441"
        if let Some(rest) = line.strip_prefix("// Image ") {
            if let (Some(c), Some(d)) = (rest.find(": "), rest.rfind(" - ")) {
                if let Ok(n) = rest[d + 3..].trim().parse::<u32>() {
                    images.push((n, &rest[c + 2..d]));
                }
            }
        }
    }
    images.sort();
    let mut blocks = Vec::new();
    for piece in src[first_ns..].split("\n// Namespace: ").skip(1) {
        let (ns, body) = piece.split_once('\n').unwrap_or((piece, ""));
        if let Some(c) = head.captures(body) {
            blocks.push(Block {
                ns: ns.trim(),
                body,
                kind: c.get(1).unwrap().as_str(),
                name: c.get(2).unwrap().as_str(),
                tdi: c[3].parse().unwrap_or(u32::MAX),
            });
        }
    }
    Dump { blocks, images }
}

impl Dump<'_> {
    /// TypeDefIndex ranges of the named images.
    pub fn ranges(&self, names: &[&str]) -> Vec<(u32, u32)> {
        let mut v = Vec::new();
        for (i, (start, name)) in self.images.iter().enumerate() {
            if names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                let end = self.images.get(i + 1).map(|x| x.0).unwrap_or(u32::MAX);
                v.push((*start, end));
            }
        }
        v
    }
}

pub fn in_ranges(r: &[(u32, u32)], tdi: u32) -> bool {
    r.iter().any(|(a, b)| *a <= tdi && tdi < *b)
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_alphanumeric() || c == '_' { c } else { '_' }).collect()
}

/// A field line of dump.cs: `\t<modifiers and type> <name>; // 0x<offset>` -> (modifiers+type, name, offset)
pub fn dump_field(line: &str) -> Option<(&str, &str, i64)> {
    let l = line.strip_prefix('\t')?;
    if l.starts_with('[') {
        return None;
    }
    let (decl, off) = l.rsplit_once("; // 0x")?;
    let off = i64::from_str_radix(off.trim_end(), 16).ok()?;
    if decl.contains(';') || decl.contains('=') {
        return None;
    }
    let (mods, name) = decl.rsplit_once(' ')?;
    if name.is_empty() {
        return None;
    }
    Some((mods, name, off))
}

/// sanitised full name -> (is value type, instance field offsets, static field offsets)
fn dump_types(d: &Dump) -> HashMap<String, (bool, Vec<i64>, Vec<i64>)> {
    let mut types: HashMap<String, (bool, Vec<i64>, Vec<i64>)> = HashMap::new();
    for b in &d.blocks {
        let full = if b.ns.is_empty() { b.name.to_string() } else { format!("{}.{}", b.ns, b.name) };
        let key = sanitize(&full);
        if types.contains_key(&key) {
            continue;
        }
        let mut inst = Vec::new();
        let mut stat = Vec::new();
        let mut seen_head = false;
        for line in b.body.split('\n') {
            if !seen_head {
                if line.contains("// TypeDefIndex: ") {
                    seen_head = true;
                }
                continue;
            }
            if line == "}" || line.starts_with("\t// Methods") || line.starts_with("\t// Properties") {
                break;
            }
            if let Some((mods, _, off)) = dump_field(line) {
                let mods = format!(" {mods} ");
                if mods.contains(" const ") {
                    continue;
                }
                if mods.contains(" static ") { stat.push(off) } else { inst.push(off) }
            }
        }
        // A generic definition whose layout depends on its type arguments prints 0x0 for every
        // field; those are not offsets and must not override the C layout.
        if b.name.contains('<') {
            for v in [&mut inst, &mut stat] {
                if v.len() > 1 && v.iter().all(|o| *o == 0) {
                    v.iter_mut().for_each(|o| *o = -1); // marks the list as unusable
                }
            }
        }
        types.insert(key, (b.kind == "struct" || b.kind == "enum", inst, stat));
    }
    types
}

// ---- il2cpp.h -----------------------------------------------------------------------------

struct Layout {
    size: i64,
    align: i64,
    dsize: i64,
    members: Vec<Member>,
    forced: bool,
}

struct Header<'a> {
    text: &'a str,
    /// struct name -> (base, position of the first body line)
    index: HashMap<&'a str, (Option<&'a str>, usize)>,
    dump: HashMap<String, (bool, Vec<i64>, Vec<i64>)>,
    /// value type -> largest size its neighbours in dump.cs allow
    maxsize: HashMap<String, i64>,
    memo: HashMap<String, Option<Rc<Layout>>>,
    member: Regex,
    names: HashMap<String, Rc<str>>,
}

fn word_len(s: &str) -> usize {
    s.bytes().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_').count()
}

impl<'a> Header<'a> {
    fn new(text: &'a str, dump: HashMap<String, (bool, Vec<i64>, Vec<i64>)>) -> Self {
        let mut index = HashMap::new();
        let mut pos = 0usize;
        for line in text.split_inclusive('\n') {
            let next = pos + line.len();
            if let Some(rest) = line.strip_prefix("struct ") {
                let n = word_len(rest);
                if n > 0 {
                    let name = &rest[..n];
                    let mut tail = rest[n..].trim();
                    let mut base = None;
                    if let Some(t) = tail.strip_prefix(": ") {
                        let bn = word_len(t);
                        if bn > 0 {
                            base = Some(&t[..bn]);
                            tail = t[bn..].trim();
                        }
                    }
                    // forward declarations end in ';' and are skipped
                    if tail.is_empty() || tail == "{" {
                        index.entry(name).or_insert((base, next));
                    }
                }
            }
            pos = next;
        }
        Header {
            text,
            index,
            dump,
            maxsize: HashMap::new(),
            memo: HashMap::new(),
            member: Regex::new(r"^\s*(?:const\s+)?(?:struct\s+)?(\w+)\s*((?:\*\s*(?:const\s*)?)*)(\w+)\s*(?:\[(\d+)\])?\s*;").unwrap(),
            names: HashMap::new(),
        }
    }

    fn intern(&mut self, s: &str) -> Rc<str> {
        if let Some(r) = self.names.get(s) {
            return r.clone();
        }
        let r: Rc<str> = Rc::from(s);
        self.names.insert(s.to_string(), r.clone());
        r
    }

    /// (base, [(type, pointer depth, field, array length)]); None when unknown or opaque
    fn raw(&self, name: &str) -> Option<(Option<&'a str>, Vec<(String, u32, String, u32)>)> {
        // MethodInfo's body has anonymous unions; nobody needs its insides
        if name == "MethodInfo" {
            return None;
        }
        let (base, pos) = *self.index.get(name)?;
        let text: &'a str = self.text;
        let from = pos.saturating_sub(1);
        let body = match text[from..].find("\n};") {
            Some(e) if from + e + 1 >= pos => &text[pos..from + e + 1],
            _ => "",
        };
        let mut body = body;
        if body.trim_start().starts_with('{') {
            body = &body[body.find('{').unwrap() + 1..];
        }
        if body.contains('{') {
            return None; // nested anonymous union / struct
        }
        let mut out = Vec::new();
        for line in body.split('\n') {
            if line.trim().is_empty() {
                continue;
            }
            let fixed;
            let line = if line.contains("unsigned int ") {
                fixed = line.replace("unsigned int ", "uint32_t ");
                fixed.as_str()
            } else {
                line
            };
            let c = self.member.captures(line)?;
            out.push((
                c[1].to_string(),
                c[2].matches('*').count() as u32,
                c[3].to_string(),
                c.get(4).and_then(|m| m.as_str().parse().ok()).unwrap_or(0),
            ));
        }
        Some((base, out))
    }

    fn layout(&mut self, name: &str, stack: &mut Vec<String>) -> Option<Rc<Layout>> {
        if let Some(m) = self.memo.get(name) {
            return m.clone();
        }
        if stack.iter().any(|s| s == name) {
            return None;
        }
        let Some((base, mem)) = self.raw(name) else {
            self.memo.insert(name.to_string(), None);
            return None;
        };
        let mut forced: Option<Vec<i64>> = None;
        if let Some(stem) = name.strip_suffix("_StaticFields") {
            if let Some(t) = self.dump.get(stem) {
                if t.2.len() == mem.len() && t.2.iter().all(|o| (0..0x1000000).contains(o)) {
                    forced = Some(t.2.clone());
                }
            }
        } else if let Some(stem) = name.strip_suffix("_Fields") {
            if let Some(t) = self.dump.get(stem) {
                if t.1.len() == mem.len() && t.1.iter().all(|o| *o >= 0) {
                    let f: Vec<i64> = if t.0 { t.1.clone() } else { t.1.iter().map(|o| o - 0x10).collect() };
                    if !f.iter().any(|o| *o < 0) {
                        forced = Some(f);
                    }
                }
            }
        }
        let (mut off, mut end, mut align) = (0i64, 0i64, 1i64);
        let mut members: Vec<Member> = Vec::new();
        stack.push(name.to_string());
        if let Some(b) = base {
            let Some(bl) = self.layout(b, stack) else {
                stack.pop();
                self.memo.insert(name.to_string(), None);
                return None;
            };
            off = bl.dsize;
            end = bl.dsize;
            align = bl.align;
            members = bl.members.clone();
        }
        for (i, (typ, ptr, field, arr)) in mem.iter().enumerate() {
            let (mut sz, al) = if *ptr > 0 {
                (8, 8)
            } else if let Some(p) = prim(typ) {
                p
            } else {
                let Some(sub) = self.layout(typ, stack) else {
                    stack.pop();
                    self.memo.insert(name.to_string(), None);
                    return None;
                };
                let s = sub.size.max(1);
                (s.min(*self.maxsize.get(typ.as_str()).unwrap_or(&s)), sub.align)
            };
            if *arr > 0 {
                sz *= *arr as i64;
            }
            off = match &forced {
                Some(f) => f[i],
                None => (off + al - 1) / al * al,
            };
            let t = self.intern(typ);
            let f = self.intern(field);
            members.push((off, t, *ptr, *arr, f, sz));
            off += sz;
            end = end.max(off);
            align = align.max(al);
        }
        stack.pop();
        let mut size = (end + align - 1) / align * align;
        size = size.min((*self.maxsize.get(name).unwrap_or(&size)).max(1));
        let res = Rc::new(Layout { size, align, dsize: end.min(size), members, forced: forced.is_some() });
        self.memo.insert(name.to_string(), Some(res.clone()));
        Some(res)
    }
}

// ---- script.json --------------------------------------------------------------------------

#[derive(Deserialize)]
struct Entry {
    #[serde(rename = "Address", default)]
    address: u64,
    #[serde(rename = "Signature", default)]
    signature: Option<String>,
}

#[derive(Deserialize)]
struct Script {
    #[serde(rename = "ScriptMethod", default)]
    methods: Vec<Entry>,
    #[serde(rename = "ScriptMetadata", default)]
    metadata: Vec<Entry>,
}

/// "RET NAME (T a, T b);" -> the (base type, pointer depth) of the return value and every parameter
fn sig_types(sig: &str) -> Option<Vec<(String, u32)>> {
    fn typ(s: &str) -> (String, u32) {
        let ptr = s.matches('*').count() as u32;
        let b = format!("{s} ").replace("const ", " ").replace("struct ", " ").replace('*', "");
        (b.trim().to_string(), ptr)
    }
    let s = sig.trim_end().trim_end_matches(';').trim_end();
    let s = s.strip_suffix(')')?;
    let open = s.find('(')?;
    let head = s[..open].trim_end();
    let sp = head.rfind(char::is_whitespace)?;
    let mut out = vec![typ(&head[..sp])];
    for p in s[open + 1..].split(',') {
        let p = p.trim();
        if p.is_empty() || p == "void" {
            continue;
        }
        let n = p.bytes().rev().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_').count();
        if n == 0 {
            return None;
        }
        out.push(typ(&p[..p.len() - n]));
    }
    Some(out)
}

fn resolve_overlaps(members: Vec<Member>, size: i64) -> Vec<Member> {
    // keep one member per byte: on overlap the smaller (more specific) member wins
    let mut kept: Vec<Member> = Vec::new();
    for m in members {
        let (off, sz) = (m.0, m.5.max(1));
        if off + sz > size && m.3 == 0 {
            continue;
        }
        let clash: Vec<usize> = kept.iter().enumerate()
            .filter(|(_, k)| k.0 < off + sz && off < k.0 + k.5.max(1))
            .map(|(i, _)| i)
            .collect();
        if !clash.is_empty() {
            if clash.iter().all(|i| kept[*i].5.max(1) > sz) {
                for i in clash.into_iter().rev() {
                    kept.remove(i);
                }
            } else {
                continue;
            }
        }
        kept.push(m);
    }
    kept.sort_by_key(|k| k.0);
    kept
}

pub struct Built {
    pub methods: usize,
    pub structs: usize,
}

/// Writes `game_rvas.txt` and `layouts.json` into `out_dir`.
pub fn build(
    dump: &Dump,
    game: &[(u32, u32)],
    header_path: &Path,
    script_path: &Path,
    out_dir: &Path,
    class_fix: bool,
    prog: &dyn Fn(&str),
) -> Result<Built, String> {
    // every method body of the game's assemblies
    // plain methods, and the compiled instances listed under generic ones ("|-RVA: 0x...")
    let rva = Regex::new(r"(?:// |\|-)RVA: 0x([0-9A-Fa-f]+) ").unwrap();
    let mut rvas: Vec<u64> = Vec::new();
    for b in dump.blocks.iter().filter(|b| in_ranges(game, b.tdi)) {
        for c in rva.captures_iter(b.body) {
            if let Ok(v) = u64::from_str_radix(&c[1], 16) {
                if v != 0 {
                    rvas.push(v);
                }
            }
        }
    }
    rvas.sort();
    rvas.dedup();
    if rvas.is_empty() {
        return Err("The game's own assembly has no compiled methods.".into());
    }
    let game_set: HashSet<u64> = rvas.iter().copied().collect();
    let txt: String = rvas.iter().map(|r| format!("{r}\n")).collect();
    std::fs::write(out_dir.join("game_rvas.txt"), txt).map_err(|e| format!("Couldn't write the method list: {e}"))?;

    prog("Reading the type layouts");
    let htext = std::fs::read_to_string(header_path).map_err(|e| format!("Couldn't read il2cpp.h: {e}"))?;
    let mut hdr = Header::new(&htext, dump_types(dump));

    prog("Reading the method signatures");
    let sbytes = std::fs::read(script_path).map_err(|e| format!("Couldn't read script.json: {e}"))?;
    let script: Script = serde_json::from_slice(&sbytes).map_err(|e| format!("Couldn't parse script.json: {e}"))?;
    drop(sbytes);

    // which structs are needed, and how many pointer hops deep
    let mut roots: HashMap<String, i32> = HashMap::new();
    let mut root = |name: &str, hops: i32, roots: &mut HashMap<String, i32>| {
        if prim(name).is_some() || !hdr.index.contains_key(name) {
            return;
        }
        match roots.get_mut(name) {
            Some(h) => *h = (*h).max(hops),
            None => {
                roots.insert(name.to_string(), hops);
            }
        }
    };
    for m in &script.methods {
        let Some(types) = m.signature.as_deref().and_then(sig_types) else { continue };
        let is_game = game_set.contains(&m.address);
        for (base, ptr) in types {
            if is_game {
                root(&base, 2, &mut roots);
            } else if ptr == 0 {
                root(&base, 0, &mut roots);
            }
        }
    }
    // static classes have no instance methods, so nothing above reaches their class struct
    for m in &script.metadata {
        let s = m.signature.as_deref().unwrap_or("").replace('*', "");
        let s = s.trim();
        if let Some(stem) = s.strip_suffix("_c") {
            if hdr.index.contains_key(format!("{stem}_StaticFields").as_str()) {
                root(s, 1, &mut roots);
            }
        }
    }
    drop(script);

    prog("Working out the struct layouts");
    let mut order: Vec<String> = Vec::new();
    let mut out: HashMap<String, Rc<Layout>> = HashMap::new();
    for _ in 0..3 {
        order.clear();
        out.clear();
        let mut full: HashMap<String, i32> = HashMap::new();
        let mut queue: Vec<String> = Vec::new();
        let mut want = |name: &str, hops: i32, hdr: &Header, full: &mut HashMap<String, i32>, queue: &mut Vec<String>| {
            if prim(name).is_some() || !hdr.index.contains_key(name) || *full.get(name).unwrap_or(&-1) >= hops {
                return;
            }
            full.insert(name.to_string(), hops);
            queue.push(name.to_string());
        };
        let mut sorted: Vec<(&String, &i32)> = roots.iter().collect();
        sorted.sort();
        for (n, h) in sorted {
            want(n, *h, &hdr, &mut full, &mut queue);
        }
        while let Some(name) = queue.pop() {
            let hops = full[&name];
            let Some(lay) = hdr.layout(&name, &mut Vec::new()) else { continue };
            if !out.contains_key(&name) {
                order.push(name.clone());
            }
            out.insert(name.clone(), lay.clone());
            // a class object drags in its class struct (vtable, statics) at the same depth
            if hops > 0 {
                if let Some(stem) = name.strip_suffix("_o") {
                    want(&format!("{stem}_c"), hops, &hdr, &mut full, &mut queue);
                }
            }
            for (_, typ, ptr, _, _, _) in &lay.members {
                if prim(typ).is_some() {
                    continue;
                }
                if *ptr == 0 {
                    want(typ, hops, &hdr, &mut full, &mut queue);
                } else if hops > 0 {
                    want(typ, hops - 1, &hdr, &mut full, &mut queue);
                }
            }
        }
        // value types that are smaller than C rules say (packed / explicit layout): in a struct
        // whose offsets came from dump.cs, a member cannot run into the next one
        let mut changed = 0;
        for lay in out.values().filter(|l| l.forced) {
            let mut mem: Vec<&Member> = lay.members.iter().collect();
            mem.sort_by(|a, b| (a.0, &a.1, a.2, a.3, &a.4, a.5).cmp(&(b.0, &b.1, b.2, b.3, &b.4, b.5)));
            for w in mem.windows(2) {
                let (off, typ, ptr, arr, _, sz) = w[0];
                let gap = w[1].0 - off;
                if *ptr > 0 || *arr > 0 || prim(typ).is_some() || gap <= 0 || gap >= *sz {
                    continue;
                }
                let mut names = vec![typ.to_string()];
                if let Some(stem) = typ.strip_suffix("_o") {
                    names.push(format!("{stem}_Fields"));
                }
                for t in names {
                    if *hdr.maxsize.get(&t).unwrap_or(&(1 << 60)) > gap {
                        hdr.maxsize.insert(t, gap);
                        changed += 1;
                    }
                }
            }
        }
        if changed == 0 {
            break;
        }
        hdr.memo.clear();
    }

    prog("Writing the struct layouts");
    let f = std::fs::File::create(out_dir.join("layouts.json")).map_err(|e| format!("Couldn't write the layouts: {e}"))?;
    let mut w = std::io::BufWriter::with_capacity(1 << 20, f);
    let werr = |e: std::io::Error| format!("Couldn't write the layouts: {e}");
    w.write_all(b"{\"structs\":[").map_err(werr)?;
    let class1 = out.get("Il2CppClass_1").cloned();
    for (n, name) in order.iter().enumerate() {
        let lay = &out[name];
        let mut mem: Vec<Member> = lay.members.clone();
        // flatten "fields" of X_o so code reads obj->speed instead of obj->fields.speed
        if name.ends_with("_o") {
            let mut flat: Vec<Member> = Vec::new();
            for m in &mem {
                match out.get(&*m.1) {
                    Some(sub) if &*m.4 == "fields" && m.2 == 0 => {
                        flat.extend(sub.members.iter().map(|s| (m.0 + s.0, s.1.clone(), s.2, s.3, s.4.clone(), s.5)));
                    }
                    _ => flat.push(m.clone()),
                }
            }
            let mut names: HashSet<String> = HashSet::new();
            mem = Vec::with_capacity(flat.len());
            for (off, typ, ptr, arr, field, sz) in flat {
                let mut f = field.to_string();
                while names.contains(&f) {
                    f.push('_');
                }
                names.insert(f.clone());
                mem.push((off, typ, ptr, arr, Rc::from(f.as_str()), sz));
            }
        }
        if class_fix && (name.ends_with("_c") || name == "Il2CppClass") {
            if let Some(c1) = &class1 {
                let sf = mem.iter().find(|m| &*m.4 == "static_fields").cloned();
                let vt = mem.iter().find(|m| &*m.4 == "vtable").cloned();
                if let (Some(sf), Some(vt)) = (sf, vt) {
                    mem = c1.members.iter().filter(|m| m.0 < 0x50).cloned().collect();
                    for (off, t, p, f, sz) in CLASS_FIX {
                        let t: Rc<str> = if f == "static_fields" { sf.1.clone() } else { Rc::from(t) };
                        mem.push((off, t, p, 0, Rc::from(f), sz));
                    }
                    mem.push(vt);
                }
            }
        }
        let kept = resolve_overlaps(mem, lay.size.max(1));
        if n > 0 {
            w.write_all(b",").map_err(werr)?;
        }
        write!(w, "{{\"n\":\"{}\",\"s\":{},\"m\":[", name, lay.size).map_err(werr)?;
        for (i, (off, typ, ptr, arr, field, sz)) in kept.iter().enumerate() {
            if i > 0 {
                w.write_all(b",").map_err(werr)?;
            }
            write!(w, "[{off},\"{typ}\",{ptr},{arr},\"{field}\",{sz}]").map_err(werr)?;
        }
        w.write_all(b"]}").map_err(werr)?;
    }
    w.write_all(b"]}").map_err(werr)?;
    w.flush().map_err(werr)?;
    Ok(Built { methods: rvas.len(), structs: order.len() })
}
