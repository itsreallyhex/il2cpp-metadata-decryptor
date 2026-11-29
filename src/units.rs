//! Writes one .cs file per game class: the exact declarations from the metadata, with every
//! method body filled in from the cleaned-up Ghidra decompile of the compiled code.

use crate::layouts::{in_ranges, Dump};
use regex::{Captures, Regex};
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub struct Written {
    pub files: usize,
    pub methods: usize,
    pub missing: usize,
}

/// Read-only constants of the ELF, so table lookups and pooled constants can be shown.
/// The compiler turns `cond ? 0.35f : 0.6f` into a load from a table and the decompiler
/// then shows only the table's address; the values are in the file.
struct Rodata {
    d: Vec<u8>,
    base: u64,
    segs: Vec<(u64, u64, u64)>,
}

impl Rodata {
    fn open(path: &Path, base: u64) -> Option<Self> {
        let d = std::fs::read(path).ok()?;
        if d.len() < 64 || &d[..4] != b"\x7fELF" {
            return None;
        }
        let u64at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        let phoff = u64at(32) as usize;
        let phentsize = u16::from_le_bytes([d[54], d[55]]) as usize;
        let phnum = u16::from_le_bytes([d[56], d[57]]) as usize;
        let mut segs = Vec::new();
        for i in 0..phnum {
            let o = phoff + i * phentsize;
            if o + 56 > d.len() {
                break;
            }
            let t = u32::from_le_bytes(d[o..o + 4].try_into().unwrap());
            let fl = u32::from_le_bytes(d[o + 4..o + 8].try_into().unwrap());
            if t == 1 && fl & 2 == 0 {
                segs.push((u64at(o + 16), u64at(o + 8), u64at(o + 32)));
            }
        }
        Some(Rodata { d, base, segs })
    }

    fn at(&self, va: u64, n: u64) -> Option<&[u8]> {
        for (seg_va, off, fsz) in &self.segs {
            if *seg_va <= va && va + n <= seg_va + fsz {
                let s = (off + va - seg_va) as usize;
                return self.d.get(s..s + n as usize);
            }
        }
        None
    }

    fn num(x: f64) -> Option<String> {
        if x.is_nan() || x.abs() > 1e12 || (x != 0.0 && x.abs() < 1e-12) {
            return None;
        }
        // 7 significant digits, shortest form
        let v: f64 = format!("{:.6e}", x).parse().unwrap_or(x);
        Some(format!("{v}"))
    }

    fn note(&self, c: &Captures) -> String {
        let text = c[0].to_string();
        let Ok(addr) = u64::from_str_radix(&c[2], 16) else { return text };
        let Some(raw) = self.at(addr.wrapping_sub(self.base), 16) else { return text };
        let f32s: Vec<Option<String>> = (0..4).map(|i| Self::num(f32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap()) as f64)).collect();
        let f64s: Vec<Option<String>> = (0..2).map(|i| Self::num(f64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap()))).collect();
        let i32s: Vec<i32> = (0..4).map(|i| i32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap())).collect();
        if text.starts_with('&') {
            let mut parts = Vec::new();
            if f32s[0].is_some() && f32s[1].is_some() {
                parts.push(format!("float[] {{{}}}", f32s.iter().flatten().cloned().collect::<Vec<_>>().join(", ")));
            }
            parts.push(format!("int[] {{{}}}", i32s.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(", ")));
            return format!("{text} /* constant table: {} */", parts.join(" or "));
        }
        let mut parts = Vec::new();
        if let Some(f) = &f32s[0] {
            parts.push(format!("float {f}"));
        }
        if let Some(f) = &f64s[0] {
            parts.push(format!("double {f}"));
        }
        parts.push(format!("int {}", i32s[0]));
        format!("{text} /* constant: {} */", parts.join(" or "))
    }
}

struct Cleaner {
    strings: HashMap<String, String>,
    rodata: Option<Rodata>,
    /// runtime helpers recognised by how the game code uses them: FUN_xxx -> readable name
    helpers: HashMap<String, &'static str>,
    const_ref: Regex,
    ptr_cast: Regex,
    null_method: Regex,
    only_null_method: Regex,
    string_lit: Regex,
    fun: Regex,
    init_head: Regex,
    assign: Regex,
    cctor_head: Regex,
    class_init: Regex,
    if_head: Regex,
    flag_set: Regex,
    meta_str: Regex,
    statics: Regex,
    ctor: Regex,
    member: Regex,
    this: Regex,
    null: Regex,
}

fn indent_of(l: &str) -> &str {
    &l[..l.len() - l.trim_start_matches([' ', '\t']).len()]
}

/// The decompiler wraps long statements over several lines; this puts each statement back
/// on one line (and drops its warning comments) so the cleanup can work line by line.
fn join_lines(c: &str) -> String {
    let mut out = String::with_capacity(c.len());
    let mut cur = String::new();
    let mut depth = 0i32;
    let lines: Vec<&str> = c.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let warn = |x: &str| x.starts_with("/* WARNING:") && x.ends_with("*/");
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim();
        if warn(t) {
            continue;
        }
        if cur.is_empty() {
            cur.push_str(l.trim_end());
        } else {
            let keep = cur.trim_end().len();
            cur.truncate(keep);
            let call = t.starts_with('(') && cur.ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '>');
            if !(call || t.is_empty() || cur.ends_with('(') || t.starts_with(')') || t.starts_with(',') || t.starts_with(';')) {
                cur.push(' ');
            }
            cur.push_str(t);
        }
        let (mut q, mut esc) = ('\0', false);
        for ch in t.chars() {
            if q != '\0' {
                if esc { esc = false } else if ch == '\\' { esc = true } else if ch == q { q = '\0' }
            } else {
                match ch {
                    '"' | '\'' => q = ch,
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
            }
        }
        let next = lines[i + 1..].iter().map(|x| x.trim()).find(|x| !warn(x)).unwrap_or("");
        let e = cur.trim_end();
        let open = !e.trim().is_empty()
            && (depth > 0 || !(e.ends_with(';') || e.ends_with('{') || e.ends_with('}') || e.ends_with(':') || e.ends_with("*/")));
        if open && !next.is_empty() && next != "{" {
            continue;
        }
        out.push_str(cur.trim_end());
        out.push('\n');
        cur.clear();
        depth = 0;
    }
    if !cur.is_empty() {
        out.push_str(&cur);
        out.push('\n');
    }
    out
}

impl Cleaner {
    fn new(strings: HashMap<String, String>, rodata: Option<Rodata>) -> Self {
        Cleaner {
            strings,
            rodata,
            helpers: HashMap::new(),
            const_ref: Regex::new(r"(&(?:UNK|DAT)_|\b_?DAT_)([0-9a-f]{8})\b").unwrap(),
            ptr_cast: Regex::new(r"\((?:[\w<>,\.]+_(?:o|array|c)|Il2CppObject|Il2CppClass|MethodInfo(?:_\w+)?) \*\)").unwrap(),
            null_method: Regex::new(r",\s*\(MethodInfo \*\)0x0\)").unwrap(),
            only_null_method: Regex::new(r"\(\(MethodInfo \*\)0x0\)").unwrap(),
            string_lit: Regex::new(r"\bStringLiteral_[0-9a-f]+\b").unwrap(),
            fun: Regex::new(r"\b(?:thunk_)?FUN_[0-9a-f]+\b").unwrap(),
            init_head: Regex::new(r"^if \((?:\((\w+) & 1\) == 0|(\w+) == '\\0')\) \{$").unwrap(),
            assign: Regex::new(r"^\w+ = \w+;$").unwrap(),
            cctor_head: Regex::new(r"^if \(.*(?:cctor_finished_or_no_cctor|_TypeInfo\b.*) == 0\) \{$").unwrap(),
            class_init: Regex::new(r"^(?:\w+ = )?il2cpp_runtime_class_init\([^;]*\);$").unwrap(),
            if_head: Regex::new(r"^if \(.*\) \{$").unwrap(),
            flag_set: Regex::new(r"^\w+ = (?:1|true|'\\x01'|\w+);$").unwrap(),
            meta_str: Regex::new(r#"il2cpp_metadata\(&("(?:[^"\\]|\\.)*")\)"#).unwrap(),
            statics: Regex::new(r"\b([\w<>,\.]+)_TypeInfo->static_fields->").unwrap(),
            ctor: Regex::new(r"___(c?ctor)\(").unwrap(),
            member: Regex::new(r"\b([A-Za-z]\w*(?:<[\w<>,\.]*>)?(?:_\w+(?:<[\w<>,\.]*>)?)*?)__([A-Za-z<][\w<>,\.]*)\(").unwrap(),
            this: Regex::new(r"\b__this\b").unwrap(),
            null: Regex::new(r"\bNULL\b").unwrap(),
        }
    }

    /// Finds the runtime's helper functions from the shapes the compiler always emits around
    /// them, so they don't have to be listed per game.
    fn learn(&mut self, code: &HashMap<u64, String>) {
        const F: &str = r"((?:thunk_)?FUN_[0-9a-f]+)";
        let stmt = Regex::new(&format!(r"^(\w+ = (?:\([^()]*\))?)?{F}\((.*)\);$")).unwrap();
        let meta_arg = Regex::new(r"^&(?:\S+_TypeInfo|StringLiteral_\w+|Method_\S+|Field_\S+)$").unwrap();
        let class_arg = Regex::new(r"^[\w<>,\.]+_TypeInfo$").unwrap();
        let array_arg = Regex::new(r"^[\w<>,\.]+___TypeInfo,[^,]+$").unwrap();
        let iface = Regex::new(&format!(r"{F}\([\w>\-\.]+,[\w<>,\.]+_TypeInfo,(?:0x)?[0-9a-f]+\)")).unwrap();
        let meta_val = Regex::new(&format!(r"= (?:\([^()]*\))?{F}\(&(?:StringLiteral_\w+|\S+_TypeInfo|Method_\S+)\)")).unwrap();
        let boxing = Regex::new(&format!(r"\(Il2CppObject \*\){F}\(\w+,&\w+\)")).unwrap();
        let mut n: [HashMap<String, usize>; 10] = Default::default();
        const INIT: usize = 0; const CCTOR: usize = 1; const NOARG: usize = 2; const BARRIER: usize = 3; const NEW: usize = 4;
        const ARRAY: usize = 5; const IFACE: usize = 6; const META: usize = 7; const BOX: usize = 8; const CAST: usize = 9;
        for text in code.values() {
            let mut prev = "";
            for l in text.split('\n') {
                let l = l.trim();
                if !l.contains("FUN_") {
                    prev = l;
                    continue;
                }
                let mut add = |k: usize, f: &str| *n[k].entry(f.to_string()).or_default() += 1;
                if let Some(c) = stmt.captures(l) {
                    let (assigned, f, args) = (c.get(1).is_some(), &c[2], &c[3]);
                    let head = prev.starts_with("if (") && prev.ends_with('{');
                    if head && prev.contains("typeHierarchy") && !assigned {
                        add(CAST, f);
                    } else if head && (prev.contains("cctor_finished") || prev.contains("_TypeInfo")) && prev.ends_with("== 0) {") {
                        add(CCTOR, f);
                    } else if !assigned && args.is_empty() {
                        // not the generic-class init, which sits behind a flag test
                        if !(head && prev.contains("& 1) == 0")) {
                            add(NOARG, f);
                        }
                    } else if !assigned && meta_arg.is_match(args) {
                        add(INIT, f);
                    } else if !assigned && (args.starts_with('&') || args.contains("m_Items")) {
                        add(BARRIER, f);
                    } else if assigned && class_arg.is_match(args) {
                        add(NEW, f);
                    } else if assigned && array_arg.is_match(args) {
                        add(ARRAY, f);
                    }
                }
                for c in iface.captures_iter(l) { add(IFACE, &c[1]); }
                for c in meta_val.captures_iter(l) { add(META, &c[1]); }
                for c in boxing.captures_iter(l) { add(BOX, &c[1]); }
                prev = l;
            }
        }
        let pick = |k: usize, name: &'static str, helpers: &mut HashMap<String, &'static str>| {
            let mut v: Vec<(&String, &usize)> = n[k].iter().filter(|x| !helpers.contains_key(x.0)).collect();
            v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            if let Some((f, c)) = v.first() {
                if **c >= 20 {
                    helpers.insert(f.to_string(), name);
                }
            }
        };
        let h = &mut self.helpers;
        pick(CCTOR, "il2cpp_runtime_class_init", h);
        pick(INIT, "il2cpp_init_metadata", h);
        // the no-argument throwers every method ends in: null check first, bounds second
        pick(BARRIER, "il2cpp_gc_wbarrier", h);
        pick(NOARG, "ThrowNullReferenceException", h);
        pick(NOARG, "ThrowIndexOutOfRangeException", h);
        pick(NEW, "il2cpp_object_new", h);
        pick(ARRAY, "il2cpp_array_new", h);
        pick(IFACE, "il2cpp_interface_method", h);
        pick(META, "il2cpp_metadata", h);
        pick(BOX, "il2cpp_box", h);
        pick(CAST, "ThrowInvalidCastException", h);
    }

    /// Removes the blocks the compiler adds to every method and C# does implicitly:
    /// lazy metadata init, static constructor checks, null and bounds checks, GC barriers.
    fn drop_blocks(&self, c: &str) -> String {
        let lines: Vec<&str> = c.split('\n').collect();
        let mut out: Vec<&str> = Vec::with_capacity(lines.len());
        let mut i = 0;
        'outer: while i < lines.len() {
            let l = lines[i];
            let ind = indent_of(l);
            let body = &l[ind.len()..];
            let inner = |k: usize| -> Option<&str> {
                let x = lines.get(k)?;
                let x = x.strip_prefix(ind)?.strip_prefix("  ")?;
                (!x.starts_with(' ')).then_some(x)
            };
            let closes = |k: usize| lines.get(k).map(|x| x.strip_prefix(ind) == Some("}")).unwrap_or(false);
            // the garbage collector's bookkeeping after storing a reference
            if body.starts_with("il2cpp_gc_wbarrier(") && body.ends_with(");") {
                i += 1;
                continue;
            }
            if body.starts_with("if (") && body.ends_with('{') {
                // any block that only does runtime bookkeeping: metadata init, class init, flags
                {
                    let (mut k, mut calls) = (i + 1, 0);
                    while let Some(x) = inner(k) {
                        if x.starts_with("il2cpp_init_metadata(") && x.ends_with(");") || self.class_init.is_match(x) {
                            calls += 1;
                        } else if !self.flag_set.is_match(x) {
                            break;
                        }
                        k += 1;
                    }
                    if calls > 0 && closes(k) {
                        i = k + 1;
                        continue;
                    }
                }
                // if ((flag & 1) == 0) { init(&X); ...; flag = 1; }
                if let Some(cap) = self.init_head.captures(body) {
                    let v = cap.get(1).or(cap.get(2)).map(|m| m.as_str()).unwrap_or("");
                    let sets = [format!("{v} = 1;"), format!("{v} = '\\x01';"), format!("{v} = true;")];
                    let mut j = i + 1;
                    while j < lines.len() && j < i + 400 {
                        if lines[j].strip_prefix(ind).map(|x| x.starts_with('}')).unwrap_or(false) {
                            break;
                        }
                        if inner(j).map(|x| sets.iter().any(|s| s == x)).unwrap_or(false) {
                            let mut k = j + 1;
                            while inner(k).map(|x| self.assign.is_match(x)).unwrap_or(false) {
                                k += 1;
                            }
                            if closes(k) {
                                i = k + 1;
                                continue 'outer;
                            }
                        }
                        j += 1;
                    }
                }
                // if (X_TypeInfo->cctor_finished == 0) { class_init(); }
                if self.cctor_head.is_match(body) && inner(i + 1).map(|x| self.class_init.is_match(x)).unwrap_or(false) {
                    let mut k = i + 2;
                    while inner(k).map(|x| self.assign.is_match(x)).unwrap_or(false) {
                        k += 1;
                    }
                    if closes(k) {
                        i = k + 1;
                        continue;
                    }
                }
                // the type check on storing into an array of references
                if body.contains("element_class)") && body.ends_with("== 0)) {") {
                    let mut k = i + 1;
                    while k < i + 3 && inner(k).map(|x| x.ends_with(");") && x.contains('(')).unwrap_or(false) {
                        k += 1;
                    }
                    if k > i + 1 && closes(k) {
                        i = k + 1;
                        continue;
                    }
                }
                // if (x == 0) { ThrowNullReferenceException(); }
                if self.if_head.is_match(body)
                    && matches!(inner(i + 1), Some("ThrowNullReferenceException();") | Some("ThrowIndexOutOfRangeException();"))
                    && closes(i + 2)
                {
                    i += 3;
                    continue;
                }
            }
            out.push(l);
            i += 1;
        }
        out.join("\n")
    }

    /// `c` has already been through `join_lines`.
    fn clean(&self, c: &str) -> String {
        let mut c = c.to_string();
        if let Some(r) = &self.rodata {
            c = self.const_ref.replace_all(&c, |x: &Captures| r.note(x)).into_owned();
        }
        if !self.helpers.is_empty() {
            c = self.fun.replace_all(&c, |x: &Captures| {
                self.helpers.get(&x[0]).map(|s| s.to_string()).unwrap_or_else(|| x[0].to_string())
            }).into_owned();
        }
        c = self.null_method.replace_all(&c, ")").into_owned();
        c = self.only_null_method.replace_all(&c, "()").into_owned();
        c = self.ptr_cast.replace_all(&c, "").into_owned();
        c = self.drop_blocks(&c);
        c = c.replace(",0x0)", ",NULL)").replace("(0x0)", "(NULL)").replace("== 0x0)", "== NULL)").replace("!= 0x0)", "!= NULL)");
        // closer to how the C# would read
        c = self.statics.replace_all(&c, "$1.").into_owned();
        c = c.replace("->m_Items[", "[").replace("->max_length", ".Length").replace("->", ".");
        c = self.ctor.replace_all(&c, "__$1(").into_owned();
        c = self.member.replace_all(&c, "$1.$2(").into_owned();
        c = self.this.replace_all(&c, "this").into_owned();
        c = self.null.replace_all(&c, "null").into_owned();
        c = self.string_lit.replace_all(&c, |x: &Captures| {
            self.strings.get(&x[0]).cloned().unwrap_or_else(|| x[0].to_string())
        }).into_owned();
        c = self.meta_str.replace_all(&c, "$1").into_owned();
        c
    }
}

/// The statements between the outer braces of a decompiled function, re-indented.
fn body_of(c: &str, indent: &str) -> Vec<String> {
    let lines: Vec<&str> = c.split('\n').collect();
    let Some(open) = lines.iter().position(|l| *l == "{") else {
        return c.lines().filter(|l| !l.trim().is_empty()).map(|l| format!("{indent}{l}")).collect();
    };
    let close = lines.iter().rposition(|l| *l == "}").unwrap_or(lines.len());
    let mut out: Vec<String> = Vec::new();
    let mut blank = true;
    for l in &lines[open + 1..close.max(open + 1)] {
        if l.trim().is_empty() {
            if !blank {
                out.push(String::new());
            }
            blank = true;
            continue;
        }
        blank = false;
        // the decompiler indents with two spaces; C# files use tabs
        let stripped = l.strip_prefix("  ").unwrap_or(l);
        let n = (stripped.len() - stripped.trim_start_matches(' ').len()) / 2;
        out.push(format!("{indent}{}{}", "\t".repeat(n), stripped.trim_start_matches(' ')));
    }
    while out.last().map(|l| l.is_empty()).unwrap_or(false) {
        out.pop();
    }
    out
}

/// `Outer<A.B>.Inner.Deeper` -> `Outer<A.B>` (split at the first dot outside <>)
fn top_of(name: &str) -> &str {
    let mut depth = 0;
    for (i, ch) in name.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => depth -= 1,
            '.' if depth == 0 && i > 0 => return &name[..i],
            _ => {}
        }
    }
    name
}

fn safe(name: &str, max: usize) -> String {
    let mut s = String::new();
    let mut last_us = false;
    for c in name.chars() {
        let c = if c.is_ascii_alphanumeric() || c == '_' || c == '.' { c } else { '_' };
        if c == '_' && last_us {
            continue;
        }
        last_us = c == '_';
        s.push(c);
    }
    let mut s = s.trim_matches('.').to_string();
    if s.is_empty() {
        s = "_class".into();
    }
    if s.len() > max {
        s.truncate(max);
    }
    const RESERVED: [&str; 22] = ["CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"];
    if RESERVED.contains(&s.to_ascii_uppercase().as_str()) {
        s.insert(0, '_');
    }
    s
}

const BANNER: &str = "// Rebuilt from the game's compiled code. Class, field and method declarations are exact\n// (they come from the game's metadata). Method bodies are decompiled machine code: the\n// logic is the game's, but it reads like C rather than the original C#.\n\n";

/// `dec_dir` holds the Ghidra script's output (_code.txt, _strings.tsv, _base.txt).
pub fn write(
    dump: &Dump,
    game: &[(u32, u32)],
    dec_dir: &Path,
    lib: &Path,
    code_dir: &Path,
    prog: &dyn Fn(f32, &str),
) -> Result<Written, String> {
    let raw = std::fs::read_to_string(dec_dir.join("_code.txt")).map_err(|_| "The decompiler didn't produce any code.".to_string())?;
    let mut code: HashMap<u64, String> = HashMap::new();
    for piece in raw.split("//@@ ").skip(1) {
        let (head, body) = piece.split_once('\n').unwrap_or((piece, ""));
        if let Ok(a) = u64::from_str_radix(head.split(' ').next().unwrap_or(""), 16) {
            code.insert(a, join_lines(body));
        }
    }
    drop(raw);
    if code.is_empty() {
        return Err("The decompiler didn't produce any code.".into());
    }

    let mut strings = HashMap::new();
    if let Ok(t) = std::fs::read_to_string(dec_dir.join("_strings.tsv")) {
        for line in t.split('\n') {
            if let Some((k, v)) = line.split_once('\t') {
                strings.insert(k.to_string(), format!("\"{}\"", v.trim_end_matches('\r').replace('"', "\\\"")));
            }
        }
    }
    let base = std::fs::read_to_string(dec_dir.join("_base.txt")).ok()
        .and_then(|s| u64::from_str_radix(s.trim(), 16).ok()).unwrap_or(0);
    let mut cleaner = Cleaner::new(strings, Rodata::open(lib, base));
    cleaner.learn(&code);

    // top-level type -> its blocks (the type itself and everything nested in it)
    let mut order: Vec<(String, String)> = Vec::new();
    let mut groups: HashMap<(String, String), Vec<usize>> = HashMap::new();
    let mut outer_ns: HashMap<&str, Vec<(u32, &str)>> = HashMap::new();
    for b in &dump.blocks {
        if in_ranges(game, b.tdi) && top_of(b.name).len() == b.name.len() {
            outer_ns.entry(b.name).or_default().push((b.tdi, b.ns));
        }
    }
    for (i, b) in dump.blocks.iter().enumerate() {
        if !in_ranges(game, b.tdi) {
            continue;
        }
        // dump.cs gives nested types no namespace: they belong with their outer type
        let top = top_of(b.name);
        let ns = if top.len() != b.name.len() && b.ns.is_empty() {
            outer_ns.get(top).and_then(|v| v.iter().min_by_key(|x| x.0.abs_diff(b.tdi))).map(|x| x.1).unwrap_or("")
        } else {
            b.ns
        };
        let key = (ns.to_string(), top.to_string());
        if !groups.contains_key(&key) {
            order.push(key.clone());
        }
        groups.entry(key).or_default().push(i);
    }

    let rva_line = Regex::new(r"^\t// RVA: (-1|0x[0-9A-Fa-f]+) ").unwrap();
    let inst_line = Regex::new(r"^\t\|-RVA: 0x([0-9A-Fa-f]+) ").unwrap();
    let _ = std::fs::remove_dir_all(code_dir);
    std::fs::create_dir_all(code_dir).map_err(|e| format!("Couldn't create the code folder: {e}"))?;
    let mut used: HashSet<String> = HashSet::new();
    let mut made: HashSet<String> = HashSet::new();
    let (mut files, mut methods, mut missing) = (0usize, 0usize, 0usize);
    let total = order.len().max(1);

    for (n, key) in order.iter().enumerate() {
        if n % 64 == 0 {
            prog(n as f32 / total as f32, "Writing the class files");
        }
        let mut text = String::from(BANNER);
        for &bi in &groups[key] {
            let b = &dump.blocks[bi];
            text.push_str("// Namespace: ");
            text.push_str(b.ns);
            text.push('\n');
            let lines: Vec<&str> = b.body.trim_end().split('\n').collect();
            let mut pending: Option<Option<u64>> = None; // Some(None) = generic, no body of its own
            let mut i = 0;
            while i < lines.len() {
                let l = lines[i];
                if let Some(c) = rva_line.captures(l) {
                    pending = Some(u64::from_str_radix(c[1].trim_start_matches("0x"), 16).ok().filter(|_| &c[1] != "-1"));
                    i += 1;
                    continue; // addresses mean nothing in source code
                }
                if let (Some(p), Some(sig)) = (pending, l.strip_suffix(" { }")) {
                    pending = None;
                    let mut rva = p;
                    let mut note = "";
                    // a generic method is compiled once per kind of type argument; show the first
                    if rva.is_none() && lines.get(i + 1).map(|x| x.trim_start().starts_with("/* GenericInstMethod")).unwrap_or(false) {
                        let mut j = i + 2;
                        while j < lines.len() && !lines[j].trim_start().starts_with("*/") {
                            if rva.is_none() {
                                if let Some(c) = inst_line.captures(lines[j]) {
                                    rva = u64::from_str_radix(&c[1], 16).ok();
                                    note = lines.get(j + 1).map(|x| x.trim_start().trim_start_matches("|-")).unwrap_or("");
                                }
                            }
                            j += 1;
                        }
                        i = j; // drop the instance list
                    }
                    match rva.and_then(|r| code.get(&r)) {
                        Some(c) if !c.starts_with("// decompile failed") && !c.starts_with("// (no decompile)") => {
                            methods += 1;
                            text.push_str(sig);
                            text.push_str("\n\t{\n");
                            if !note.is_empty() {
                                text.push_str(&format!("\t\t// compiled for {note}\n"));
                            }
                            for bl in body_of(&cleaner.clean(c), "\t\t") {
                                text.push_str(&bl);
                                text.push('\n');
                            }
                            text.push_str("\t}\n");
                        }
                        Some(_) => {
                            missing += 1;
                            text.push_str(sig);
                            text.push_str(" { /* the decompiler could not read this method */ }\n");
                        }
                        None => {
                            if rva.is_some() {
                                missing += 1;
                            }
                            text.push_str(sig);
                            text.push_str(if rva.is_some() { " { /* not decompiled */ }\n" } else { " { }\n" });
                        }
                    }
                    i += 1;
                    continue;
                }
                if !l.trim().is_empty() {
                    pending = None;
                }
                text.push_str(l);
                text.push('\n');
                i += 1;
            }
            text.push('\n');
        }

        let folder = if key.0.is_empty() { code_dir.to_path_buf() } else { code_dir.join(safe(&key.0, 80)) };
        let fkey = folder.to_string_lossy().to_ascii_lowercase();
        if made.insert(fkey.clone()) {
            std::fs::create_dir_all(&folder).map_err(|e| format!("Couldn't create a code folder: {e}"))?;
        }
        let mut name = safe(&key.1, 90);
        while !used.insert(format!("{fkey}\\{}", name.to_ascii_lowercase())) {
            name.push('_');
        }
        std::fs::write(folder.join(format!("{name}.cs")), text.replace('\n', "\r\n"))
            .map_err(|e| format!("Couldn't write {name}.cs: {e}"))?;
        files += 1;
    }
    Ok(Written { files, methods, missing })
}
