// v10.9.0 · Vía 2 (Eduardo, 11-dic-2026): the optional bridge with an app the person already has open (Claude Desktop, ChatGPT/Codex
// Desktop). It is OFF by default and the page warns before it is turned on. Vía 1 (CLIs, the bundled binaries, Ollama / LM Studio,
// own accounts) stays the main path.
//
// How it works: NEO listens on 127.0.0.1 only, on a random port, for one folder. Turning it on writes `.neo-bridge.json` in that folder
// with the port and a one-time ticket that expires (8 hours). The open app, told once with the «link instruction», runs
// `<NEO> neo-bridge next` in that folder to take NEO's next turn, and `<NEO> neo-bridge reply` (its answer on standard input) to hand it
// back. Nothing leaves this computer through the bridge; turning it off forgets the ticket and deletes the file.

use serde_json::{json, Value};
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const FILE_NAME: &str = ".neo-bridge.json";
const TTL_S: u64 = 8 * 3600;
const MAX_BODY: usize = 1_000_000;
const CONNECTED_WINDOW_S: u64 = 45;

struct Bridge {
    port: u16,
    ticket: String,
    folder: PathBuf,
    started: Instant,
    queue: VecDeque<(String, String)>,
    replies: HashMap<String, String>,
    last_seen: Option<Instant>,
    waiting: HashMap<String, Arc<tokio::sync::Notify>>,
    stop: Arc<tokio::sync::Notify>,
}

fn state() -> &'static Mutex<Option<Bridge>> {
    static S: OnceLock<Mutex<Option<Bridge>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(None))
}

fn fresh_ticket() -> String {
    // four OS-seeded SipHash keys mixed with the clock and the process id: 256 bits, never reused
    let mut out = String::with_capacity(64);
    for i in 0..4u64 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(i);
        h.write_u128(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
        h.write_u32(std::process::id());
        out.push_str(&format!("{:016x}", h.finish()));
    }
    out
}

fn same(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn expired(b: &Bridge) -> bool {
    b.started.elapsed() > Duration::from_secs(TTL_S)
}

pub fn status() -> Value {
    let g = state().lock().ok();
    let Some(b) = g.as_ref().and_then(|g| g.as_ref()) else {
        return json!({ "on": false, "connected": false });
    };
    let connected = b.last_seen.map(|t| t.elapsed() < Duration::from_secs(CONNECTED_WINDOW_S)).unwrap_or(false);
    json!({
        "on": !expired(b),
        "connected": connected && !expired(b),
        "folder": crate::clean_display_path(&b.folder),
        "port": b.port,
        "expires_in_s": TTL_S.saturating_sub(b.started.elapsed().as_secs()),
        "waiting_turns": b.queue.len(),
    })
}

pub fn link_instruction(folder: &PathBuf, es: bool) -> String {
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| "NEO".to_string());
    let dir = folder.to_string_lossy().to_string();
    if es {
        format!(
            "Eres el motor de NEO para la carpeta «{dir}». Repite este ciclo hasta que te diga que pares:\n\
             1. En esa carpeta ejecuta: \"{exe}\" neo-bridge next\n\
             2. Si devuelve una tarea, resuélvela tal como pide (sigue su sistema y sus reglas) y entrega tu respuesta completa con: \"{exe}\" neo-bridge reply (tu respuesta por la entrada estándar).\n\
             3. Si dice que no hay tareas, espera 5 segundos y vuelve al paso 1.\n\
             No ejecutes otra cosa con NEO ni salgas de esa carpeta."
        )
    } else {
        format!(
            "You are NEO's engine for the folder «{dir}». Repeat this cycle until I tell you to stop:\n\
             1. In that folder run: \"{exe}\" neo-bridge next\n\
             2. If it returns a task, solve it as it asks (follow its system and rules) and hand back your full answer with: \"{exe}\" neo-bridge reply (your answer on standard input).\n\
             3. If it says there are no tasks, wait 5 seconds and go back to step 1.\n\
             Do not run anything else with NEO and do not leave that folder."
        )
    }
}

pub async fn start(folder: PathBuf, es: bool) -> Result<Value, String> {
    if !folder.is_dir() {
        return Err("Choose a folder that exists on this computer".to_string());
    }
    stop();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let ticket = fresh_ticket();
    let expires = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) + TTL_S;
    let file = folder.join(FILE_NAME);
    let body = json!({ "port": port, "ticket": ticket, "expires_unix": expires, "note": "NEO bridge: local only, deleted when turned off" });
    std::fs::write(&file, serde_json::to_vec_pretty(&body).unwrap_or_default()).map_err(|e| format!("could not write {}: {}", FILE_NAME, e))?;
    let stop_n = Arc::new(tokio::sync::Notify::new());
    if let Ok(mut g) = state().lock() {
        *g = Some(Bridge {
            port,
            ticket: ticket.clone(),
            folder: folder.clone(),
            started: Instant::now(),
            queue: VecDeque::new(),
            replies: HashMap::new(),
            last_seen: None,
            waiting: HashMap::new(),
            stop: stop_n.clone(),
        });
    }
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_n.notified() => break,
                acc = listener.accept() => {
                    let Ok((sock, peer)) = acc else { continue };
                    if !peer.ip().is_loopback() { continue; }
                    let t = ticket.clone();
                    tauri::async_runtime::spawn(async move { let _ = serve(sock, &t).await; });
                }
            }
        }
    });
    Ok(json!({ "ok": true, "status": status(), "instruction": link_instruction(&folder, es) }))
}

pub fn stop() -> bool {
    let old = state().lock().ok().and_then(|mut g| g.take());
    if let Some(b) = old {
        b.stop.notify_waiters();
        b.stop.notify_one();
        let _ = std::fs::remove_file(b.folder.join(FILE_NAME));
        for (_, n) in b.waiting {
            n.notify_waiters();
        }
        return true;
    }
    false
}

async fn serve(mut sock: tokio::net::TcpStream, ticket: &str) -> std::io::Result<()> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    let head_end;
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), sock.read(&mut tmp)).await.map_err(|_| std::io::ErrorKind::TimedOut)??;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = i + 4;
            break;
        }
        if buf.len() > 16_384 {
            return reply(&mut sock, 431, "{}").await;
        }
    }
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut len = 0usize;
    let mut given = String::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            if k == "content-length" {
                len = v.trim().parse().unwrap_or(0);
            } else if k == "x-neo-ticket" {
                given = v.trim().to_string();
            }
        }
    }
    if len > MAX_BODY {
        return reply(&mut sock, 413, "{\"error\":\"too large\"}").await;
    }
    while buf.len() < head_end + len {
        let n = tokio::time::timeout(Duration::from_secs(20), sock.read(&mut tmp)).await.map_err(|_| std::io::ErrorKind::TimedOut)??;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[head_end..(head_end + len).min(buf.len())]).to_string();
    if !same(&given, ticket) {
        return reply(&mut sock, 401, "{\"error\":\"this bridge ticket is not valid; turn the bridge on again in NEO\"}").await;
    }
    let out = route(&method, &target, body);
    reply(&mut sock, out.0, &out.1).await
}

fn route(method: &str, target: &str, body: String) -> (u16, String) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut g = match state().lock() {
        Ok(g) => g,
        Err(_) => return (500, "{}".to_string()),
    };
    let Some(b) = g.as_mut() else {
        return (410, "{\"error\":\"the bridge is off\"}".to_string());
    };
    if expired(b) {
        drop(g);
        stop();
        return (410, "{\"error\":\"the bridge expired; turn it on again in NEO\"}".to_string());
    }
    b.last_seen = Some(Instant::now());
    let out = match (method, path) {
        ("GET", "/ping") => (200, json!({ "ok": true }).to_string()),
        ("GET", "/next") => match b.queue.pop_front() {
            Some((id, text)) => (200, json!({ "id": id, "task": text }).to_string()),
            None => (200, json!({ "id": null, "task": null }).to_string()),
        },
        ("POST", "/reply") => {
            let id = query.split('&').find_map(|kv| kv.strip_prefix("id=")).unwrap_or("").to_string();
            if id.is_empty() || !b.waiting.contains_key(&id) {
                (404, json!({ "error": "no task is waiting with that id" }).to_string())
            } else {
                b.replies.insert(id.clone(), body);
                if let Some(n) = b.waiting.get(&id) {
                    n.notify_one();
                }
                (200, json!({ "ok": true }).to_string())
            }
        }
        _ => (404, json!({ "error": "unknown" }).to_string()),
    };
    drop(g);
    out
}

async fn reply(sock: &mut tokio::net::TcpStream, code: u16, body: &str) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        401 => "Unauthorized",
        404 => "Not Found",
        410 => "Gone",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    let msg = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        code,
        reason,
        body.len(),
        body
    );
    sock.write_all(msg.as_bytes()).await?;
    sock.shutdown().await
}

/// The model turn through the bridge (provider «bridge» in hands_model): it waits for the open app's answer, up to 15 minutes, and
/// stops at once with Pause / Stop.
pub async fn ask_model(system: &str, prompt: &str, cancel: Option<Arc<tokio::sync::Notify>>) -> Result<String, String> {
    let id = format!("t{:x}", RandomState::new().build_hasher().finish());
    let notify = Arc::new(tokio::sync::Notify::new());
    {
        let mut g = state().lock().map_err(|_| "bridge state".to_string())?;
        let b = g.as_mut().ok_or_else(|| "The bridge with your open app is off: turn it on in Connections → My PC".to_string())?;
        if expired(b) {
            return Err("The bridge expired: turn it on again in Connections → My PC".to_string());
        }
        let text = format!("SYSTEM:\n{}\n\nTASK:\n{}", system.trim(), prompt.trim());
        b.queue.push_back((id.clone(), text));
        b.waiting.insert(id.clone(), notify.clone());
    }
    let cancel = cancel.unwrap_or_else(|| Arc::new(tokio::sync::Notify::new()));
    let res = tokio::select! {
        _ = notify.notified() => Ok(()),
        _ = cancel.notified() => Err("cancelled".to_string()),
        _ = tokio::time::sleep(Duration::from_secs(15 * 60)) => Err("Your open app did not answer in 15 minutes; check that it is still following the link instruction".to_string()),
    };
    let mut g = state().lock().map_err(|_| "bridge state".to_string())?;
    let Some(b) = g.as_mut() else { return Err("The bridge was turned off".to_string()) };
    b.waiting.remove(&id);
    b.queue.retain(|(q, _)| q != &id);
    let answer = b.replies.remove(&id);
    res?;
    answer.filter(|a| !a.trim().is_empty()).ok_or_else(|| "The bridge was turned off before your app answered".to_string())
}

// ---------------------------------------------------------------- the `neo-bridge` subcommand (run by the open app, in the folder)

fn http(port: u16, ticket: &str, method: &str, path: &str, body: &str) -> Result<(u16, String), String> {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).map_err(|_| "NEO is not listening: open NEO and turn the bridge on".to_string())?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
    let req = format!(
        "{} {} HTTP/1.1\r\nhost: 127.0.0.1\r\nx-neo-ticket: {}\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        method,
        path,
        ticket,
        body.len(),
        body
    );
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).to_string();
    let code = text.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    Ok((code, body))
}

fn find_file() -> Option<PathBuf> {
    let mut dir = std::env::current_dir().ok()?;
    for _ in 0..6 {
        let f = dir.join(FILE_NAME);
        if f.is_file() {
            return Some(f);
        }
        if !dir.pop() {
            break;
        }
    }
    None
}

/// `NEO neo-bridge next | reply | ping`. Returns the process exit code.
pub fn run_cli(args: &[String]) -> i32 {
    let verb = args.get(2).map(|s| s.as_str()).unwrap_or("next");
    let Some(file) = find_file() else {
        eprintln!("No {} here: run this in the folder where NEO's bridge is on.", FILE_NAME);
        return 2;
    };
    let cfg: Value = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
    let port = cfg.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
    let ticket = cfg.get("ticket").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if port == 0 || ticket.is_empty() {
        eprintln!("{} is not valid: turn the bridge on again in NEO.", FILE_NAME);
        return 2;
    }
    let res = match verb {
        "ping" => http(port, &ticket, "GET", "/ping", ""),
        "next" => http(port, &ticket, "GET", "/next", ""),
        "reply" => {
            let mut answer = String::new();
            let _ = std::io::stdin().read_to_string(&mut answer);
            let id = std::fs::read_to_string(file.with_file_name(".neo-bridge-last")).unwrap_or_default();
            http(port, &ticket, "POST", &format!("/reply?id={}", id.trim()), &answer)
        }
        _ => {
            eprintln!("Use: neo-bridge next | reply | ping");
            return 2;
        }
    };
    match res {
        Ok((200, body)) => {
            if verb == "next" {
                let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                match (v.get("id").and_then(|x| x.as_str()), v.get("task").and_then(|x| x.as_str())) {
                    (Some(id), Some(task)) => {
                        let _ = std::fs::write(file.with_file_name(".neo-bridge-last"), id);
                        println!("{}", task);
                    }
                    _ => println!("NO_TASKS"),
                }
            } else {
                println!("OK");
            }
            0
        }
        Ok((code, body)) => {
            eprintln!("NEO answered {}: {}", code, body);
            1
        }
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tickets_are_long_and_fresh() {
        let a = fresh_ticket();
        let b = fresh_ticket();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert!(same(&a, &a.clone()));
        assert!(!same(&a, &b));
    }

    #[test]
    fn instruction_names_the_folder_and_both_verbs() {
        let f = PathBuf::from("C:/x/proyecto");
        let s = link_instruction(&f, true);
        assert!(s.contains("proyecto") && s.contains("neo-bridge next") && s.contains("neo-bridge reply"));
        let e = link_instruction(&f, false);
        assert!(e.contains("standard input"));
    }

    #[test]
    fn off_by_default() {
        assert_eq!(status().get("on").and_then(|v| v.as_bool()), Some(false));
    }
}
