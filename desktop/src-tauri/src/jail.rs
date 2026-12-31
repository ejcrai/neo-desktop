//! T-80 · A command nobody was asked about cannot leave the project's folder: Windows itself stops it (AppContainer, no administrator).
//! NEO starts itself with `--neo-contenedor`; that small process opens the container, runs the command in it and returns its output and exit code.
//! What it cannot hold is never run in silence: `run` answers Err and the person is asked.
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const FLAG: &str = "--neo-contenedor";
pub const CANNOT: i32 = 0x4E45; // the container could not be opened: nothing ran

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Order {
    pub name: String,
    pub argv: Vec<String>,
    pub cwd: String,
}

/// One container per set of folders: a project's program does not reach another project's folder.
/// `salt` changes each time the permission is taken back: whatever a moved folder kept opens nothing any more.
pub fn name_for(roots: &[PathBuf], salt: &str) -> String {
    let mut all: Vec<String> = roots.iter().map(|r| r.to_string_lossy().to_lowercase()).collect();
    all.sort();
    let mut h: u64 = 0xcbf29ce484222325;
    for b in format!("{}|{}", salt, all.join("|")).bytes() {
        h = (h ^ b as u64).wrapping_mul(0x100000001b3);
    }
    format!("NEO.trabajo.{:016x}", h)
}

fn quoted(x: &str) -> String {
    if !x.is_empty() && !x.contains(|c: char| c.is_whitespace() || c == '"') {
        return x.to_string();
    }
    let (mut out, mut bars) = (String::from("\""), 0usize);
    for c in x.chars() {
        match c {
            '\\' => bars += 1,
            '"' => { out.push_str(&"\\".repeat(bars * 2 + 1)); out.push('"'); bars = 0; }
            _ => { out.push_str(&"\\".repeat(bars)); out.push(c); bars = 0; }
        }
    }
    out.push_str(&"\\".repeat(bars * 2));
    out.push('"');
    out
}

/// The command line as Windows wants it; cmd.exe reads its own in another way.
pub fn command_line(argv: &[String]) -> String {
    let first = argv.first().map(|a| Path::new(a).file_stem().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default()).unwrap_or_default();
    if first == "cmd" {
        if let Some(i) = argv.iter().position(|a| a.eq_ignore_ascii_case("/c")) {
            let rest = &argv[i + 1..];
            let body = if rest.len() == 1 && Path::new(&rest[0]).is_file() { quoted(&rest[0]) } else if rest.len() == 1 { rest[0].clone() } else { rest.iter().map(|a| quoted(a)).collect::<Vec<_>>().join(" ") };
            return format!("{} /D /S /C \"{}\"", quoted(&argv[0]), body);
        }
    }
    argv.iter().map(|a| quoted(a)).collect::<Vec<_>>().join(" ")
}

/// What a contained program says when it met the wall: the network, or a place outside its folder.
pub fn met_the_wall(text: &str) -> Option<&'static str> {
    let t = text.to_lowercase();
    if ["getaddrinfo", "code: 'enotfound'", "eai_again", "winerror 10013", "nameresolutionerror", "could not resolve host", "err_internet_disconnected"].iter().any(|w| t.contains(w)) {
        return Some("net");
    }
    if ["permissionerror: [errno 13]", "permissionerror: [winerror 5]", "eacces", "eperm: operation not permitted", "access is denied", "acceso denegado", "permission denied", "unable to create directory", "cannot lock ref", "unauthorizedaccess", "is not recognized as an internal", "no se reconoce como un comando"].iter().any(|w| t.contains(w)) {
        return Some("out");
    }
    if t.contains("enoent") && t.contains("syscall: 'spawn") {
        return Some("out");                                                  // Node's own folder is closed to containers: a program that starts another Node
    }
    None
}

/// Since 3.12 Python closes its temporary folders to everyone but the person, and the container is not the person: every program that uses one would
/// fail. Inside the container they are made with the folder's own permission. Only how the program starts changes, not Python's installation.
const TEMP_FOLDERS: &str = "import os,sys\nclass _M:\n def __init__(s,f): s.f=f\n def __call__(s,p,mode=511,**k): return s.f(p,511 if mode==448 else mode,**k)\nos.mkdir=_M(os.mkdir)\n";

pub fn python_start(argv: &[String]) -> Vec<String> {
    let mut i = 1;
    while i < argv.len() && argv[i].starts_with('-') && argv[i] != "-" {
        let a = argv[i].as_str();
        let own = |tail: &str, from: usize| {
            let mut v = argv[..i].to_vec();
            v.extend(["-c".to_string(), format!("{}{}", TEMP_FOLDERS, tail)]);
            v.extend_from_slice(&argv[from..]);
            v
        };
        if a == "-c" && i + 1 < argv.len() {
            return own("_a=sys.argv[1:];sys.argv=['-c']+_a[1:]\nexec(compile(_a[0],'<string>','exec'),{'__name__':'__main__','__builtins__':__builtins__})", i + 1);
        }
        if a == "-m" && i + 1 < argv.len() {
            return own("import runpy\nsys.argv=sys.argv[1:]\nrunpy.run_module(sys.argv[0],run_name='__main__',alter_sys=True)", i + 1);
        }
        if a.starts_with("-c") || a.starts_with("-m") || a.len() > 2 && a[1..].chars().all(|c| c.is_ascii_alphabetic()) && a.ends_with(['c', 'm']) || a.starts_with("--") {
            return argv.to_vec();
        }
        i += if a == "-X" || a == "-W" { 2 } else { 1 };
    }
    if i >= argv.len() || argv[i] == "-" {
        return argv.to_vec();
    }
    let mut v = argv[..i].to_vec();
    v.extend(["-c".to_string(), format!("{}{}", TEMP_FOLDERS, "import runpy\nsys.argv=sys.argv[1:]\nif not sys.flags.isolated and not getattr(sys.flags,'safe_path',False): sys.path[0]=os.path.dirname(os.path.abspath(sys.argv[0]))\nrunpy.run_path(sys.argv[0],run_name='__main__')")]);
    v.extend_from_slice(&argv[i..]);
    v
}

/// How Node starts inside the container.
const NODE_START: &str = r##"'use strict';
// Node waits forever for a pipe that a Windows container never gives. Here it fails at once, and NEO asks the person.
const cp = require('child_process'), real = cp.ChildProcess.prototype.spawn;
const no = () => Object.assign(new Error('EACCES: this program starts another one and reads its answer'), { code: 'EACCES' });
const pipes = (s, from) => s === undefined || s === null || s === 'pipe' || s === 'overlapped' || Array.isArray(s) && (s.slice(0, 3).some((x, i) => i >= from && (x === undefined || x === null || x === 'pipe' || x === 'overlapped' || x && typeof x === 'object' && !('fd' in x) && !x._handle)) || s.length < 3 || s.includes('ipc') || s.slice(3).some((x) => x === 'pipe' || x === 'overlapped'));
cp.ChildProcess.prototype.spawn = function (o) { if (pipes(o && o.stdio, 0)) throw no(); return real.apply(this, arguments); };
for (const name of ['spawnSync', 'execFileSync', 'execSync']) {
  const f = cp[name];
  cp[name] = function (...a) {
    const o = a.find((x, i) => i > 0 && x && typeof x === 'object' && !Array.isArray(x)) || {};
    if (pipes(o.stdio, 0)) throw no();
    return f.apply(this, a);
  };
}
require('module').syncBuiltinESMExports();
// Finding a file's real name asks Windows about every folder up to the disk; those outside the project are closed here. The file itself is not.
const fs = require('fs'), path = require('path'), sync = fs.realpathSync, later = fs.realpath, soon = fs.promises.realpath;
const closed = (e) => e && (e.code === 'EPERM' || e.code === 'EACCES');
const name = (p) => { const x = path.resolve(p instanceof URL ? require('url').fileURLToPath(p) : String(p)); fs.statSync(x); return x; };
fs.realpathSync = Object.assign(function (p, o) { try { return sync(p, o); } catch (e) { if (!closed(e)) throw e; return name(p); } }, sync);
fs.realpath = Object.assign(function (p, o, cb) { const f = cb || o; later(p, cb ? o : undefined, (e, r) => { if (closed(e)) { try { r = name(p); e = null; } catch (x) { e = x; } } f(e, r); }); }, later);
fs.promises.realpath = async (p, o) => { try { return await soon(p, o); } catch (e) { if (!closed(e)) throw e; return name(p); } };
require('module').syncBuiltinESMExports();
"##;

/// A browser does not open inside a container. Its program is recognised by what it says, once it has failed.
pub fn opens_a_browser(program: &str) -> bool {
    let t = program.to_lowercase();
    ["chrome", "msedge", "playwright", "puppeteer", "selenium", "webdriver", "firefox"].iter().any(|w| t.contains(w))
}

/// «3.12» and nothing else.
pub fn plain_version(v: &str) -> bool {
    let p: Vec<&str> = v.split('.').collect();
    p.len() == 2 && p.iter().all(|x| !x.is_empty() && x.len() <= 3 && x.chars().all(|c| c.is_ascii_digit()))
}

/// The folder of a real Python installation, or None. Never the person's own folder nor one above it.
pub fn python_home(dir: &Path, home: Option<&Path>) -> Option<PathBuf> {
    if !(dir.join("python.exe").is_file() && dir.join("Lib").join("os.py").is_file()) || home.map(|h| h.starts_with(dir)).unwrap_or(false) || dir.parent().is_none() {
        return None;
    }
    Some(dir.to_path_buf())
}

#[cfg(not(windows))]
pub fn prepare(_: &[(PathBuf, bool)], _: Vec<String>, _: &Path, _: &Path) -> Result<Order, String> {
    Err("no container on this system".into())
}
#[cfg(not(windows))]
pub fn child_main(_: &str) -> i32 { CANNOT }
#[cfg(not(windows))]
pub fn retire(_: &Path) {}
#[cfg(not(windows))]
pub fn doubt(_: &Path, _: &[PathBuf]) {}

#[cfg(windows)]
pub use win::{child_main, doubt, prepare, retire};

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    type Ptr = *mut c_void;

    #[repr(C)] struct SidAttr { sid: Ptr, attr: u32 }
    #[repr(C)] struct SecCaps { sid: Ptr, caps: *mut SidAttr, count: u32, reserved: u32 }
    #[repr(C)] struct Startup { cb: u32, a: [*mut u16; 3], n: [u32; 8], show: u16, r2: u16, r3: *mut u8, i: Ptr, o: Ptr, e: Ptr, list: Ptr }
    #[repr(C)] struct ProcInfo { p: Ptr, t: Ptr, pid: u32, tid: u32 }
    #[repr(C)] struct JobLimit { t1: i64, t2: i64, flags: u32, min: usize, max: usize, active: u32, aff: usize, prio: u32, sched: u32, io: [u64; 6], mem: [usize; 4] }

    #[link(name = "userenv")]
    extern "system" {
        fn CreateAppContainerProfile(n: *const u16, d: *const u16, x: *const u16, c: Ptr, k: u32, sid: *mut Ptr) -> i32;
        fn DeleteAppContainerProfile(n: *const u16) -> i32;
        fn DeriveAppContainerSidFromAppContainerName(n: *const u16, sid: *mut Ptr) -> i32;
        fn GetAppContainerFolderPath(sid: *const u16, path: *mut *mut u16) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" { fn ConvertSidToStringSidW(sid: Ptr, out: *mut *mut u16) -> i32; }
    #[link(name = "kernel32")]
    extern "system" {
        fn InitializeProcThreadAttributeList(l: Ptr, n: u32, f: u32, size: *mut usize) -> i32;
        fn UpdateProcThreadAttribute(l: Ptr, f: u32, a: usize, v: *const c_void, n: usize, p: Ptr, r: *mut usize) -> i32;
        fn CreateProcessW(app: *const u16, cmd: *mut u16, a: Ptr, b: Ptr, inherit: i32, flags: u32, env: *const c_void, cwd: *const u16, si: *mut Startup, pi: *mut ProcInfo) -> i32;
        fn GetStdHandle(n: u32) -> Ptr;
        fn SetHandleInformation(h: Ptr, mask: u32, flags: u32) -> i32;
        fn WaitForSingleObject(h: Ptr, ms: u32) -> u32;
        fn GetExitCodeProcess(h: Ptr, code: *mut u32) -> i32;
        fn TerminateProcess(h: Ptr, code: u32) -> i32;
        fn ResumeThread(h: Ptr) -> u32;
        fn CreateJobObjectW(a: Ptr, n: *const u16) -> Ptr;
        fn SetInformationJobObject(j: Ptr, class: u32, info: *const c_void, n: u32) -> i32;
        fn AssignProcessToJobObject(j: Ptr, p: Ptr) -> i32;
        fn LocalFree(p: Ptr) -> Ptr;
    }
    #[repr(C)] struct SecAttr { n: u32, desc: Ptr, inherit: i32 }
    #[repr(C)] #[derive(Default)] struct FileInfo { attr: u32, times: [u32; 6], vol: u32, size: [u32; 2], links: u32, hi: u32, lo: u32 }
    #[link(name = "advapi32")]
    extern "system" { fn ConvertStringSecurityDescriptorToSecurityDescriptorW(s: *const u16, rev: u32, out: *mut Ptr, n: *mut u32) -> i32; }
    #[link(name = "user32")]
    extern "system" { fn CreateDesktopW(n: *const u16, d: Ptr, m: Ptr, f: u32, access: u32, sa: *const SecAttr) -> Ptr; }
    #[link(name = "kernel32")]
    extern "system" { fn GetFileInformationByHandle(h: Ptr, i: *mut FileInfo) -> i32; }
    #[link(name = "ole32")]
    extern "system" { fn CoTaskMemFree(p: Ptr); }

    fn w(x: &str) -> Vec<u16> { std::ffi::OsStr::new(x).encode_wide().chain(Some(0)).collect() }
    unsafe fn read(p: *const u16) -> String {
        let mut n = 0;
        while *p.add(n) != 0 { n += 1; }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }

    fn sid_of(name: &str) -> Result<(Ptr, String), String> {
        unsafe {
            let (n, mut sid) = (w(name), std::ptr::null_mut());
            if DeriveAppContainerSidFromAppContainerName(n.as_ptr(), &mut sid) != 0 || sid.is_null() {
                return Err("sid".into());
            }
            let mut s = std::ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut s) == 0 { return Err("sid text".into()); }
            let text = read(s);
            LocalFree(s as Ptr);
            Ok((sid, text))
        }
    }

    fn own_folder(sid: &str) -> Result<PathBuf, String> {
        unsafe {
            let (s, mut p) = (w(sid), std::ptr::null_mut());
            if GetAppContainerFolderPath(s.as_ptr(), &mut p) != 0 || p.is_null() { return Err("folder".into()); }
            let text = read(p);
            CoTaskMemFree(p as Ptr);
            Ok(PathBuf::from(text))
        }
    }

    fn icacls(args: &[&str]) -> bool {
        std::process::Command::new("icacls").args(args).creation_flags(0x08000000).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
            .status().map(|s| s.success()).unwrap_or(false)
    }

    #[derive(Serialize, Deserialize, Default)]
    struct Given { salt: String, names: Vec<String>, paths: Vec<(String, String, String, u64)> } // folder, sid, right, which folder it was

    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    fn book(dir: &Path) -> PathBuf { dir.join("contenedor_permisos.json") }
    /// Another program (an antivirus) may hold it for a moment: that is not an empty book, and forgetting it would leave folders open.
    fn patient<T>(mut f: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
        for _ in 0..40 {
            match f() {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => std::thread::sleep(std::time::Duration::from_millis(50)),
                done => return done,
            }
        }
        f()
    }
    fn given(dir: &Path) -> Result<Given, String> {
        match patient(|| std::fs::read(book(dir))) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| e.to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Given::default()),
            Err(e) => Err(e.to_string()),
        }
    }
    fn keep(dir: &Path, g: &Given) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let new = dir.join("contenedor_permisos.nuevo");
        std::fs::write(&new, serde_json::to_vec(g).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        patient(|| std::fs::rename(&new, book(dir))).map_err(|e| e.to_string())
    }

    fn info(p: &Path) -> Option<FileInfo> {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        let f = std::fs::OpenOptions::new().access_mode(0).share_mode(7).custom_flags(0x02000000 | 0x00200000).open(p).ok()?;
        let mut i = FileInfo::default();
        (unsafe { GetFileInformationByHandle(f.as_raw_handle() as Ptr, &mut i) } != 0).then_some(i)
    }
    fn which(p: &Path) -> u64 { info(p).map(|i| (i.hi as u64) << 32 | i.lo as u64).unwrap_or(0) }

    /// A file with another name outside the folder (a hard link) is the same file: opening the folder would open it too.
    fn tied_outside(root: &Path) -> bool {
        let (mut left, mut seen) = (vec![root.to_path_buf()], std::collections::HashMap::<(u32, u32, u32), (u32, u32)>::new());
        while let Some(d) = left.pop() {
            let Ok(all) = std::fs::read_dir(&d) else { return true };
            for e in all.flatten() {
                let Ok(t) = e.file_type() else { return true };
                if t.is_symlink() { continue; }
                if t.is_dir() { left.push(e.path()); continue; }
                if let Some(i) = info(&e.path()).filter(|i| i.links > 1) { seen.entry((i.vol, i.hi, i.lo)).or_insert((i.links, 0)).1 += 1; }
            }
        }
        seen.values().any(|(links, here)| here < links)
    }

    fn salt(dir: &Path) -> Result<String, String> {
        let _g = ONE.lock().map_err(|_| "lock")?;
        let mut g = given(dir)?;
        if g.salt.is_empty() {
            use std::hash::{BuildHasher, Hasher};
            g.salt = format!("{:016x}", std::collections::hash_map::RandomState::new().build_hasher().finish());
            keep(dir, &g)?;
        }
        Ok(g.salt)
    }

    /// Opens the folder to this container only, and writes it down first: what is given can always be taken back.
    /// Right «GIT»: what git runs by itself (its hooks and its configuration) is not written by a program nobody approved.
    fn give(dir: &Path, name: &str, sid: &str, path: &Path, right: &str) -> Result<(), String> {
        let _g = ONE.lock().map_err(|_| "lock")?;
        if right == "GIT" { let _ = std::fs::create_dir(path.join("hooks")); }
        let mut g = given(dir)?;
        let key = (path.to_string_lossy().to_string(), sid.to_string(), right.to_string(), if right == "GIT" { which(path) ^ which(&path.join("hooks")).rotate_left(21) ^ which(&path.join("config")).rotate_left(42) } else { which(path) });      // git writes its configuration as a new file
        if key.3 != 0 && g.paths.contains(&key) { return Ok(()); }
        if right == "M" && tied_outside(path) { return Err("a file of this folder is also outside".into()); }
        if !g.names.iter().any(|n| n == name) { g.names.push(name.to_string()); }
        let same = |k: &(String, String, String, u64)| k.0 == key.0 && k.1 == key.1 && k.2 == key.2;
        g.paths.retain(|k| !same(k));
        g.paths.push((key.0.clone(), key.1.clone(), key.2.clone(), 0));                       // 0: not finished yet
        keep(dir, &g)?;
        let who = |r: &str| format!("*{}:{}", sid, r);
        let done = if right == "GIT" {
            let sid = format!("*{}", sid);
            // Windows does not heed a «deny» for a container: these stop inheriting the folder's permission and get one to read
            let only = |p: &Path, rights: &[&str]| {
                let p = p.to_string_lossy().to_string();
                icacls(&[&p, "/inheritance:d", "/Q"]) && icacls(&[&p, "/remove", &sid, "/Q"]) && rights.iter().all(|r| icacls(&[&p, "/grant", &who(r), "/Q"]))
            };
            only(path, &["(RX,WD,AD)", "(OI)(CI)(IO)(M)"]) && only(&path.join("hooks"), &["(OI)(CI)(RX)"]) && (!path.join("config").is_file() || only(&path.join("config"), &["(R)"]))
        } else { icacls(&[&key.0, "/grant", &who(&format!("(OI)(CI)({})", right)), "/Q"]) };
        if !done { return Err("this disk does not keep Windows permissions".into()); }
        g.paths.retain(|k| !same(k));
        g.paths.push(key);
        keep(dir, &g)
    }

    /// Something inside may not have the permission (a file moved in): it is given again before the next command.
    pub fn doubt(dir: &Path, roots: &[PathBuf]) {
        let Ok(_g) = ONE.lock() else { return };
        let Ok(mut g) = given(dir) else { return };
        for k in g.paths.iter_mut().filter(|k| k.2 != "GIT" && roots.iter().any(|r| r.to_string_lossy() == k.0.as_str())) { k.3 = 0; }
        let _ = keep(dir, &g);
    }

    /// The person takes the permission back: the folders are closed again and the containers are removed. The names are never used again.
    pub fn retire(dir: &Path) {
        let Ok(_g) = ONE.lock() else { return };
        let Ok(g) = given(dir) else { return };
        let mut left = Given::default();
        for k in g.paths {
            let who = format!("*{}", k.1);
            let mut ok = true;
            for p in if k.2 == "GIT" { vec![PathBuf::from(&k.0), Path::new(&k.0).join("hooks"), Path::new(&k.0).join("config")] } else { vec![PathBuf::from(&k.0)] } {
                if p.exists() { ok &= icacls(&[&p.to_string_lossy(), "/remove", &who, "/Q"]) && (k.2 != "GIT" || icacls(&[&p.to_string_lossy(), "/inheritance:e", "/Q"])); }
            }
            if !ok && k.3 != 0 { left.paths.push(k); }                       // 0: this disk never took it
        }
        for n in g.names { unsafe { DeleteAppContainerProfile(w(&n).as_ptr()); } }
        if left.paths.is_empty() { let _ = patient(|| std::fs::remove_file(book(dir))); } else { let _ = keep(dir, &left); }
    }

    fn ask_python(bin: &str, first: &[String]) -> Option<(PathBuf, PathBuf, PathBuf)> {
        let out = std::process::Command::new(bin).args(first).args(["-I", "-c", "import sys;print(sys.executable);print(sys.base_prefix);print(sys.prefix)"]).creation_flags(0x08000000).output().ok()?;
        let t = String::from_utf8_lossy(&out.stdout).to_string();
        let mut l = t.lines().map(|x| PathBuf::from(x.trim()));
        Some((l.next()?, l.next()?, l.next()?))
    }

    /// roots: (folder, may write). dir: where NEO keeps its own data.
    pub fn prepare(roots: &[(PathBuf, bool)], mut argv: Vec<String>, cwd: &Path, dir: &Path) -> Result<Order, String> {
        let only: Vec<PathBuf> = roots.iter().map(|r| r.0.clone()).collect();
        let home = crate::hands::home_dir();
        if only.is_empty() || only.iter().any(|r| r.parent().is_none() || home.as_deref().map(|h| h.starts_with(r)).unwrap_or(false)) {
            return Err("the whole home folder or disk is not a project".into());          // never opened to a container
        }
        let name = name_for(&only, &salt(dir)?);
        let stem = |x: &str| Path::new(x).file_stem().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
        let prog = argv.first().cloned().unwrap_or_default();
        let (mut python, mut venv) = (None, None);
        if stem(&prog) == "py" || stem(&prog).starts_with("python") {
            let real = |p: &Path| std::fs::canonicalize(p).map(|x| x.to_string_lossy().to_lowercase());
            let bin = cwd.join(&prog);
            let launcher = stem(&prog) == "py" && prog.contains(['/', '\\', ':'])                  // Windows' «py», and only if no project could have written it
                && real(&bin).map(|b| only.iter().all(|r| real(r).map(|r| !Path::new(&b).starts_with(&r)).unwrap_or(false))).unwrap_or(false);
            if prog.contains(['/', '\\', ':']) && !launcher {                                           // written with its place: it is looked at, never run to ask it (it may be the folder's own)
                let at = bin.parent().ok_or("python")?;
                let inside = real(at).ok().map(|b| only.iter().any(|r| real(r).map(|r| Path::new(&b).starts_with(&r)).unwrap_or(true))).unwrap_or(true);
                if !inside { venv = at.parent().filter(|p| p.join("pyvenv.cfg").is_file()).map(|p| p.to_path_buf()); }
                python = match at.parent().map(|p| p.join("pyvenv.cfg")).and_then(|c| std::fs::read_to_string(c).ok()) {
                    Some(text) => {
                        let home = text.lines().find_map(|l| l.split_once('=').filter(|(k, _)| k.trim() == "home").map(|(_, v)| PathBuf::from(v.trim())));
                        if inside {                                                        // the folder's own file only counts if this computer says the same
                            let want = home.as_deref().and_then(|h| real(h).ok()).ok_or("venv")?;
                            let own = text.lines().find_map(|l| l.split_once('=').filter(|(k, _)| k.trim().starts_with("version")).map(|(_, v)| v.trim().split('.').take(2).collect::<Vec<_>>().join("."))).unwrap_or_default();
                            if !plain_version(&own) { return Err("this environment does not say its version".into()); }   // it goes after «py -»: «c…» there would be code
                            let known = [("python", vec![]), ("py", vec!["-3".to_string()]), ("py", vec![format!("-{}", own)])].iter()
                                .filter_map(|(b, a)| ask_python(b, a)).any(|x| real(&x.1).map(|r| r == want).unwrap_or(false));
                            if !known { return Err("this environment names a Python that is not this computer's".into()); }
                        }
                        home
                    }
                    None => Some(at.to_path_buf()),
                };
            } else {
                let which: Vec<String> = argv.get(1).filter(|a| stem(&prog) == "py" && a.starts_with("-3")).cloned().into_iter().collect();
                let (exe, base, env) = ask_python(&prog, &which).ok_or("python")?;
                argv.splice(..1 + which.len(), [exe.to_string_lossy().to_string()]);
                if env != base { venv = Some(env); }
                python = Some(base);
            }
            argv = python_start(&argv);
        }
        unsafe {
            let (n, mut sid) = (w(&name), std::ptr::null_mut());
            CreateAppContainerProfile(n.as_ptr(), n.as_ptr(), w("NEO: trabajo dentro de una carpeta").as_ptr(), std::ptr::null_mut(), 0, &mut sid);   // it may already be there
        }
        let (_, sid) = sid_of(&name)?;
        for (r, write) in roots {
            give(dir, &name, &sid, r, if *write { "M" } else { "RX" })?;
            if *write && r.join(".git").is_dir() { give(dir, &name, &sid, &r.join(".git"), "GIT")?; }
        }
        if let Some(p) = python {
            let p = python_home(&p, home.as_deref()).ok_or("python folder")?;
            let open = |d: &Path| ["ProgramFiles", "ProgramFiles(x86)", "SystemRoot"].iter().filter_map(std::env::var_os).any(|x| d.starts_with(x));     // Windows already opens them
            if !open(&p) { give(dir, &name, &sid, &p, "RX")?; }
            if let Some(v) = venv {                                                        // the person's own environment, outside the project
                if !v.join("pyvenv.cfg").is_file() || v.parent().is_none() || home.as_deref().map(|h| h.starts_with(&v)).unwrap_or(false) { return Err("python environment".into()); }
                if !open(&v) { give(dir, &name, &sid, &v, "RX")?; }
            }
        }
        Ok(Order { name, argv, cwd: cwd.to_string_lossy().to_string() })
    }

    pub fn child_main(text: &str) -> i32 {
        match serde_json::from_str::<Order>(text).map_err(|e| e.to_string()).and_then(|o| run(&o)) {
            Ok(code) => code,
            Err(e) => { eprintln!("neo-contenedor: {}", e); CANNOT }
        }
    }

    fn run(o: &Order) -> Result<i32, String> {
        let (sid, text) = sid_of(&o.name)?;
        let all = own_folder(&text)?;
        std::fs::create_dir_all(all.join("Temp")).map_err(|e| e.to_string())?;        // the temporary folder Windows gives every container, whatever it is told
        let own = all.join(format!("t{}", std::process::id()));                       // its own «home», gone at the end
        std::fs::create_dir_all(own.join("Roaming")).map_err(|e| e.to_string())?;
        let at = |d: &str| own.join(d).to_string_lossy().to_string();
        let mut env: std::collections::BTreeMap<String, String> = std::env::vars().filter(|(k, _)| !k.starts_with('=')).map(|(k, v)| (k.to_uppercase(), v)).collect();
        for (k, v) in [("TMPDIR", all.join("Temp").to_string_lossy().to_string()), ("APPDATA", at("Roaming")),
                       ("USERPROFILE", own.to_string_lossy().to_string()), ("HOME", own.to_string_lossy().to_string()), ("GIT_CONFIG_GLOBAL", "NUL".into())] {
            env.insert(k.into(), v);
        }
        if let Some((k, v)) = crate::hands::python_speaks_utf8() { env.insert(k.into(), v.into()); }
        let start = own.join("neo-node.cjs");
        std::fs::write(&start, NODE_START).map_err(|e| e.to_string())?;
        let more = env.get("NODE_OPTIONS").cloned().unwrap_or_default();
        env.insert("NODE_OPTIONS".into(), format!("--preserve-symlinks --preserve-symlinks-main --require \"{}\" {}", start.to_string_lossy().replace('\\', "/"), more).trim().to_string());
        let mut block: Vec<u16> = env.iter().flat_map(|(k, v)| w(&format!("{}={}", k, v))).collect();
        block.push(0);
        let done = unsafe { launch(sid, &text, o, &block) };
        let _ = std::fs::remove_dir_all(&own);
        done
    }

    unsafe fn launch(sid: Ptr, sid_text: &str, o: &Order, block: &[u16]) -> Result<i32, String> {
        let caps = SecCaps { sid, caps: std::ptr::null_mut(), count: 0, reserved: 0 };                    // no capability: no network
        let handles = [GetStdHandle(-10i32 as u32), GetStdHandle(-11i32 as u32), GetStdHandle(-12i32 as u32)];
        let mut open: Vec<Ptr> = handles.iter().copied().filter(|h| !h.is_null() && *h as isize != -1).collect();
        open.dedup();
        for h in &open { SetHandleInformation(*h, 1, 1); }
        let mut size = 0usize;
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 2, 0, &mut size);
        let mut list = vec![0usize; size / 8 + 1];
        let l = list.as_mut_ptr() as Ptr;
        if InitializeProcThreadAttributeList(l, 2, 0, &mut size) == 0
            || UpdateProcThreadAttribute(l, 0, 0x20009, &caps as *const _ as *const c_void, std::mem::size_of::<SecCaps>(), std::ptr::null_mut(), std::ptr::null_mut()) == 0
            || !open.is_empty() && UpdateProcThreadAttribute(l, 0, 0x20002, open.as_ptr() as *const c_void, open.len() * std::mem::size_of::<Ptr>(), std::ptr::null_mut(), std::ptr::null_mut()) == 0 {
            return Err("attributes".into());
        }
        let mut si: Startup = std::mem::zeroed();
        si.cb = std::mem::size_of::<Startup>() as u32;
        si.n[7] = 0x100;
        si.i = handles[0]; si.o = handles[1]; si.e = handles[2];
        si.list = l;
        // its own desktop: it sees neither the person's screen nor their windows
        let (desk, mut desc) = (w(&format!("NEO{}", std::process::id())), std::ptr::null_mut());
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(w(&format!("D:(A;;GA;;;WD)(A;;GA;;;{})S:(ML;;NW;;;LW)", sid_text)).as_ptr(), 1, &mut desc, std::ptr::null_mut()) == 0 { return Err("desktop rights".into()); }
        let sa = SecAttr { n: std::mem::size_of::<SecAttr>() as u32, desc, inherit: 0 };
        if CreateDesktopW(desk.as_ptr(), std::ptr::null_mut(), std::ptr::null_mut(), 0, 0x10000000, &sa).is_null() { return Err("desktop".into()); }
        si.a[1] = desk.as_ptr() as *mut u16;
        let mut pi: ProcInfo = std::mem::zeroed();
        let mut line = w(&command_line(&o.argv));
        let cwd = w(&o.cwd);
        let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
        let mut lim: JobLimit = std::mem::zeroed();
        lim.flags = 0x2000;                                                       // when this process ends, everything it opened ends too
        if job.is_null() || SetInformationJobObject(job, 9, &lim as *const _ as *const c_void, std::mem::size_of::<JobLimit>() as u32) == 0 { return Err("job".into()); }
        let ui: u32 = 0xFF;                                                       // no clipboard, no windows of others, no settings, no closing the session
        if SetInformationJobObject(job, 4, &ui as *const _ as *const c_void, 4) == 0 { return Err("job ui".into()); }
        // suspended until it is in the job; unicode environment; no window; extended startup
        if CreateProcessW(std::ptr::null(), line.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut(), 1, 0x4 | 0x400 | 0x08000000 | 0x80000, block.as_ptr() as *const c_void, cwd.as_ptr(), &mut si, &mut pi) == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        if AssignProcessToJobObject(job, pi.p) == 0 { TerminateProcess(pi.p, 1); return Err("job process".into()); }
        ResumeThread(pi.t);
        WaitForSingleObject(pi.p, u32::MAX);
        let mut code = 1u32;
        GetExitCodeProcess(pi.p, &mut code);
        Ok(code as i32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn v(x: &[&str]) -> Vec<String> { x.iter().map(|s| s.to_string()).collect() }

    #[test]
    fn t80_the_command_line_keeps_each_word() {
        assert_eq!(command_line(&v(&["node", "a b.js", "di \"hola\"", "c:\\x y\\"])), "node \"a b.js\" \"di \\\"hola\\\"\" \"c:\\x y\\\\\"");
        assert_eq!(command_line(&v(&["cmd", "/C", "echo a > b.txt"])), "cmd /D /S /C \"echo a > b.txt\"");
    }

    #[test]
    fn t80_python_starts_the_same_program() {
        let a = python_start(&v(&["python", "-I", "-X", "utf8", "a.py", "uno"]));
        assert_eq!((&a[..5], &a[6..]), (&v(&["python", "-I", "-X", "utf8", "-c"])[..], &v(&["a.py", "uno"])[..]));
        let b = python_start(&v(&["python", "-c", "print(1)", "x"]));
        assert_eq!(&b[3..], &v(&["print(1)", "x"])[..]);
        for same in [v(&["python"]), v(&["python", "-"]), v(&["python", "--version"])] { assert_eq!(python_start(&same), same); }
    }

    #[test]
    fn t80_each_project_has_its_own_container() {
        let (a, b) = (PathBuf::from("D:\\uno"), PathBuf::from("D:\\dos"));
        assert_ne!(name_for(&[a.clone()], "x"), name_for(&[b.clone()], "x"));
        assert_eq!(name_for(&[a.clone(), b.clone()], "x"), name_for(&[b.clone(), a.clone()], "x"));
        assert_ne!(name_for(&[a.clone()], "x"), name_for(&[a], "y"));                   // taken back, never the same again
        assert!(name_for(&[PathBuf::from("D:\\x")], "x").len() <= 64);
    }

    #[test]
    fn t80_only_a_real_python_folder_is_opened() {
        assert!(python_home(Path::new("C:\\Users"), Some(Path::new("C:\\Users\\ana"))).is_none());
        assert!(python_home(Path::new("C:\\"), None).is_none());
    }

    #[test]
    fn t80_the_wall_is_told_apart() {
        assert_eq!(met_the_wall("PermissionError: [Errno 13] Permission denied: 'x'"), Some("out"));
        assert_eq!(met_the_wall("Error: getaddrinfo ENOTFOUND a.com"), Some("net"));
        assert_eq!(met_the_wall("SyntaxError"), None);
        assert_eq!(met_the_wall("FileNotFoundError: [Errno 2] No such file or directory: 'x'"), None);
    }

    #[test]
    fn t80_a_version_written_in_the_folder_is_never_code() {
        assert!(plain_version("3.12") && plain_version("3.9"));
        for v in ["", "3", "3.", "3.12.1", "cprint(1).x", "c1.2", "3.12 -c x", "-3.12", "3.\u{0663}"] { assert!(!plain_version(v), "{v}"); }
    }
}
