//! Optional second stage: turn the decrypted metadata plus the game's libil2cpp.so into C#
//! (dump.cs and stub DLLs) by running the embedded Il2CppDumper.

use std::io::{BufRead, BufReader, Read};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

static DUMPER: &[u8] = include_bytes!("../assets/Il2CppDumper.exe");
const LIB_PATH: &str = "lib/arm64-v8a/libil2cpp.so";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct CsInfo {
    pub dir: PathBuf,
    pub dump: PathBuf,
    pub types: usize,
    pub assemblies: usize,
    pub size_mb: f32,
    /// The extracted game library, kept only when the code stage will need it.
    pub lib: Option<PathBuf>,
    /// Where the dumper's script.json and il2cpp.h are (the C# folder itself unless staged).
    pub aux: PathBuf,
    /// Temporary folder to delete once the code stage is done.
    pub stage: Option<PathBuf>,
    /// The rebuilt method bodies, when that stage ran.
    pub code: Option<crate::code::CodeInfo>,
}

fn tools_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("MetadataDecryptor")
        .join("tools")
        .join("Il2CppDumper")
}

/// Map a line of Il2CppDumper output to (progress 0..1, status text).
fn stage(line: &str) -> Option<(f32, &'static str)> {
    let l = line.to_ascii_lowercase();
    if l.contains("initializing metadata") { Some((0.08, "Reading the metadata")) }
    else if l.contains("initializing il2cpp file") { Some((0.14, "Reading the game library")) }
    else if l.contains("searching") { Some((0.20, "Searching the library for the code tables")) }
    else if l.contains("coderegistration") { Some((0.55, "Found the code tables")) }
    else if l.contains("dumping...") { Some((0.58, "Writing dump.cs")) }
    else if l.contains("generate struct") { Some((0.70, "Writing the IDA / Ghidra files")) }
    else if l.contains("generating dummy dll") { Some((0.80, "Building the DLLs")) }
    else if l.contains("dummydll: wrote") { Some((0.96, "Saving the DLLs")) }
    else if l.contains("all done") { Some((1.0, "Finished")) }
    else { None }
}

pub fn extract(
    apk: &Path,
    meta: &Path,
    out_dir: &Path,
    scripts: bool,
    keep_lib: bool,
    prog: &dyn Fn(f32, &str),
) -> Result<CsInfo, String> {
    let tools = tools_dir();
    std::fs::create_dir_all(&tools).map_err(|e| format!("Couldn't prepare the C# tool: {e}"))?;
    let exe = tools.join("Il2CppDumper.exe");
    if std::fs::metadata(&exe).map(|m| m.len() != DUMPER.len() as u64).unwrap_or(true) {
        std::fs::write(&exe, DUMPER).map_err(|e| format!("Couldn't prepare the C# tool: {e}"))?;
    }
    // the code stage needs script.json and il2cpp.h even when the user doesn't want to keep them
    let gen_struct = scripts || keep_lib;
    let cfg = format!(
        "{{\n  \"DumpMethod\": true,\n  \"DumpField\": true,\n  \"DumpProperty\": true,\n  \"DumpAttribute\": true,\n  \"DumpFieldOffset\": true,\n  \"DumpMethodOffset\": true,\n  \"DumpTypeDefIndex\": true,\n  \"GenerateDummyDll\": true,\n  \"GenerateStruct\": {gen_struct},\n  \"DummyDllAddToken\": true,\n  \"RequireAnyKey\": false,\n  \"ForceIl2CppVersion\": false,\n  \"ForceVersion\": 16,\n  \"ForceDump\": false,\n  \"NoRedirectedPointer\": false\n}}"
    );
    std::fs::write(tools.join("config.json"), cfg).map_err(|e| format!("Couldn't prepare the C# tool: {e}"))?;

    // the dumper needs the library as a real file
    prog(0.02, "Extracting the game library");
    // With the code stage on, the library and the dumper's 600 MB of helper files go to the
    // work drive instead of the output folder, which may be on a nearly full disk.
    let stage_dir = if keep_lib { crate::code::work_root().ok().map(|r| r.join("_stage")) } else { None };
    if let Some(s) = &stage_dir {
        let _ = std::fs::remove_dir_all(s);
        std::fs::create_dir_all(s.join("out")).map_err(|e| format!("Couldn't create the work folder {}: {e}", s.display()))?;
    }
    let lib = stage_dir.as_ref().map(|s| s.join("libil2cpp.so")).unwrap_or_else(|| tools.join("libil2cpp.so"));
    {
        let f = std::fs::File::open(apk).map_err(|e| format!("Couldn't open the APK: {e}"))?;
        let mut z = zip::ZipArchive::new(f).map_err(|_| "That file isn't a valid APK.".to_string())?;
        let mut e = z.by_name(LIB_PATH).map_err(|_| "This APK has no 64-bit libil2cpp.so.".to_string())?;
        let mut o = std::fs::File::create(&lib).map_err(|e| format!("Couldn't write the library: {e}"))?;
        std::io::copy(&mut e, &mut o).map_err(|e| format!("Couldn't write the library: {e}"))?;
    }

    // the tool runs from its own folder, so every path must be absolute
    let meta = &std::path::absolute(meta).unwrap_or_else(|_| meta.to_path_buf());
    let out_dir = &std::path::absolute(out_dir).unwrap_or_else(|_| out_dir.to_path_buf());
    let cs_dir = out_dir.join("C#");
    let _ = std::fs::remove_dir_all(&cs_dir);
    std::fs::create_dir_all(&cs_dir).map_err(|e| format!("Couldn't create the C# folder: {e}"))?;
    let dump_out = stage_dir.as_ref().map(|s| s.join("out")).unwrap_or_else(|| cs_dir.clone());

    let mut child = Command::new(&exe)
        .arg(&lib)
        .arg(meta)
        .arg(&dump_out)
        .current_dir(&tools)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("Couldn't start the C# tool: {e}. It needs the .NET 8 (or newer) runtime."))?;

    let mut err_text = String::new();
    let stderr = child.stderr.take();
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut e) = stderr { let _ = e.read_to_string(&mut s); }
        s
    });
    let mut last_error = String::new();
    let mut all_text = String::new();
    if let Some(out) = child.stdout.take() {
        for line in BufReader::new(out).split(b'\n').flatten() {
            let line = String::from_utf8_lossy(&line).trim().to_string();
            all_text.push_str(&line);
            all_text.push('\n');
            if let Some((f, t)) = stage(&line) { prog(f, t); }
            // "may be protected" and "JNI_OnLoad" are routine warnings, not failures
            if line.contains("ERROR:") && !line.contains("may be protected") {
                last_error = line.clone();
            }
        }
    }
    let _ = child.wait();
    if let Ok(s) = err_thread.join() { err_text = s; }
    if !keep_lib {
        let _ = std::fs::remove_file(&lib);
    }

    if !dump_out.join("dump.cs").is_file() {
        let t = format!("{all_text}\n{err_text}").to_ascii_lowercase();
        let msg = if t.contains("you must install") || t.contains("framework") && t.contains("not found") {
            "The C# tool needs the .NET 8 (or newer) runtime, which isn't installed.".to_string()
        } else if t.contains("auto mode") || t.contains("no symbol") {
            "Couldn't find the game's code tables automatically; the library is probably protected.".to_string()
        } else if !last_error.is_empty() {
            last_error.replace("ERROR:", "").trim().to_string()
        } else if !err_text.trim().is_empty() {
            err_text.lines().next().unwrap_or("").trim().to_string()
        } else {
            "The C# tool didn't produce any output.".to_string()
        };
        let _ = std::fs::remove_file(&lib);
        if let Some(s) = &stage_dir { let _ = std::fs::remove_dir_all(s); }
        return Err(msg);
    }
    // staged: only what the user asked for goes to the output folder
    if stage_dir.is_some() {
        let copy = |name: &str| std::fs::copy(dump_out.join(name), cs_dir.join(name)).map(|_| ()).map_err(|e| format!("Couldn't save {name}: {e}"));
        copy("dump.cs")?;
        if let Ok(rd) = std::fs::read_dir(dump_out.join("DummyDll")) {
            std::fs::create_dir_all(cs_dir.join("DummyDll")).map_err(|e| format!("Couldn't save the DLLs: {e}"))?;
            for e in rd.flatten() {
                if e.path().is_file() {
                    std::fs::copy(e.path(), cs_dir.join("DummyDll").join(e.file_name())).map_err(|e| format!("Couldn't save the DLLs: {e}"))?;
                }
            }
        }
        if scripts {
            if let Ok(rd) = std::fs::read_dir(&dump_out) {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().into_owned();
                    if e.path().is_file() && n != "dump.cs" { copy(&n)?; }
                }
            }
        }
    }
    let dump = cs_dir.join("dump.cs");

    if !scripts {
        if let Ok(rd) = std::fs::read_dir(&cs_dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_ascii_lowercase();
                if n.ends_with(".py") { let _ = std::fs::remove_file(e.path()); }
            }
        }
    }

    // counts for the summary
    let mut types = 0usize;
    let mut assemblies = 0usize;
    if let Ok(f) = std::fs::File::open(&dump) {
        for line in BufReader::with_capacity(1 << 20, f).split(b'\n').flatten() {
            if line.starts_with(b"// Image ") { assemblies += 1; }
            else if line.windows(17).any(|w| w == b"// TypeDefIndex: ") { types += 1; }
        }
    }
    // the DLL count is what the dumper reports as "assemblies"
    if let Ok(rd) = std::fs::read_dir(cs_dir.join("DummyDll")) {
        let n = rd.flatten().filter(|e| e.file_name().to_string_lossy().to_ascii_lowercase().ends_with(".dll")).count();
        if n > 0 { assemblies = n; }
    }
    let size_mb = std::fs::metadata(&dump).map(|m| m.len() as f32 / 1_048_576.0).unwrap_or(0.0);
    Ok(CsInfo { dir: cs_dir, dump, types, assemblies, size_mb, lib: keep_lib.then_some(lib), aux: dump_out, stage: stage_dir, code: None })
}
