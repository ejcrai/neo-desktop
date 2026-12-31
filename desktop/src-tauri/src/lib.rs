//! NEO Desktop Native Shell (Tauri v2 + Rust).
//!
//! Architecture & Security Contract:
//! 1. 100% of NEO's R9 core and H/V packs stay in Hetzner Cloud; zero core IP travels inside this binary.
//! 2. User BYOK API Keys are stored exclusively in the OS native keychain (`keyring` crate: Windows Credential Manager,
//!    macOS Keychain, Linux Secret Service) and are NEVER sent to Hetzner.
//! 3. Detects and invokes local compute (`Ollama` :11434, `LM Studio` :1234, `ComfyUI` :8188) and scoped user workspace folders.
//! 4. Native System Tray (`tray-icon`) and Single Instance (`tauri-plugin-single-instance`), zero background zombie processes on exit.

pub mod browser;
pub mod jail;    // T-80 · lo que nadie aprobó corre dentro de la carpeta: lo impone Windows
mod hands;       // bloque 11 · las manos locales del bucle «cerebro en servidor ↔ manos en Rust»
pub mod pc_guard;   // F34 · the person's own mouse or keyboard stops NEO at once
pub mod pc_uia;     // F34 · the controls of the window in front, by name (UI Automation)
pub mod pc_overlay; // F34 · el puntero de NEO y el aviso mientras usa la PC (no sale en las capturas)
pub mod pc;      // F34 · computer use en Mi PC: el ejecutor local del idioma de acciones
mod apps_window;   // Ola 2 · App NEO en su ventana dedicada
mod bridge;        // v10.9.0 · Vía 2: puente opcional con una app abierta (apagado por defecto)

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, Url, WindowEvent,
};

const KEYRING_SERVICE: &str = "cloud.neo.desktop";
const LOCAL_PC_PERMISSION_FILE: &str = "local_pc_permission.json";
const PC_PERMISSION_ALIAS_FILE: &str = "pc_permission.json";
const CUSTOM_MCPS_FILE: &str = "custom_mcps.json";
const GITHUB_REPOS_FILE: &str = "github_repos.json";
const LOCAL_SKILLS_FILE: &str = "local_skills.json";
pub const APP_UPDATE_CHECK_TIMEOUT_MS: u64 = 4500;
const DEFAULT_OPENAI_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
const KNOWN_PROVIDERS: &[&str] = &[
    "chatgpt_oauth",
    "github_copilot",
    "glm_minimax_kimi",
    "glm_minimax_kimi:zai",
    "glm_minimax_kimi:minimax",
    "glm_minimax_kimi:kimi",
    "composio",
    "wireflow",
    "wireflow_mcp",
    "wireflow_mcp_url",
    "suno",
    "suno_mcp",
    // 20 OS Keyring local API Key providers (Ola 7)
    "openai_api",
    "claude_api",
    "gemini_ai_studio",
    "grok_xai",
    "openrouter",
    "elevenlabs",
    "deepgram",
    "cartesia",
    "fal_ai",
    "replicate",
    "runway",
    "stability",
    "stability_ai",
    "ideogram",
    "recraft",
    "meshy",
    "tripo3d",
    "tavily",
    "exa",
    "firecrawl",
    "resend",
];

fn current_os() -> String {
    std::env::consts::OS.to_string()
}

pub fn clean_display_path(path: &Path) -> String {
    let raw = path.to_string_lossy().to_string();
    if let Some(rest) = raw.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{}", rest)
    } else if let Some(rest) = raw.strip_prefix("\\\\?\\") {
        rest.to_string()
    } else {
        raw
    }
}

static ACTIVE_LOCAL_TASKS: AtomicUsize = AtomicUsize::new(0);
/// The main window was closed with an app still open in its own: NEO works for it out of sight, and leaves with the last of them.
static HIDDEN_FOR_APP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static OAUTH_STATE_SEQ: AtomicUsize = AtomicUsize::new(0);

pub struct PendingOAuthEntry {
    pub scheme: String,
    pub callback_url: String,
    pub opened: AtomicBool,
    pub cancelled: AtomicBool,
    pub result: Mutex<Option<Value>>,
    pub notify: Arc<tokio::sync::Notify>,
}

pub struct DesktopState {
    pub workspace_dir: Mutex<Option<PathBuf>>,
    pub oauth_pending: Mutex<HashMap<String, Arc<PendingOAuthEntry>>>,
    pub latest_oauth_state: Mutex<Option<String>>,
    pub last_update_info: Mutex<Option<AppUpdateInfo>>,
    /// v10.9.1 · true while a My PC job runs here: an automatic update waits for it instead of restarting the app mid-job
    pub busy: std::sync::atomic::AtomicBool,
}

/// v10.9.1 · the web tells the app when a My PC job runs and when nothing does.
#[tauri::command]
fn desktop_set_busy(state: State<'_, DesktopState>, busy: bool) -> bool {
    state.busy.store(busy, std::sync::atomic::Ordering::SeqCst);
    busy
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LocalPcPermissionState {
    pub granted: bool,
    pub granted_at: Option<String>,
    pub revoked_at: Option<String>,
    pub scope: String,
    pub note: Option<String>,
    #[serde(default)]
    pub full_access: bool,
    #[serde(default)]
    pub workspace_dir: Option<String>,
    #[serde(default = "current_os")]
    pub os: String,
    /// bloque 11: «folder» (one folder, the default), «folders» (several) or «home» (the whole home folder, with exclusions).
    #[serde(default)]
    pub access: String,
    #[serde(default)]
    pub roots: Vec<AuthorizedRoot>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuthorizedRoot {
    pub path: String,
    /// «rw» (read and write) or «ro» (read only)
    #[serde(default)]
    pub mode: String,
}

pub type LocalPcPermission = LocalPcPermissionState;

impl Default for LocalPcPermissionState {
    fn default() -> Self {
        Self {
            granted: false,
            granted_at: None,
            revoked_at: None,
            scope: "local_pc".to_string(),
            note: None,
            full_access: false,
            workspace_dir: None,
            os: current_os(),
            access: String::new(),
            roots: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DetectedTool {
    pub id: String,
    pub name: String,
    pub category: String,
    #[serde(default)]
    pub installed: bool,
    pub command: Option<String>,
    pub path: Option<String>,
    pub version: Option<String>,
    pub url: Option<String>,
    #[serde(default)]
    pub replaces_cloud: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LocalStepRequest {
    pub provider: String,
    pub model: String,
    pub system: String,
    pub prompt: String,
    pub max_tokens: Option<u32>,
    pub reasoning_effort: Option<String>,
    pub candidates: Option<Vec<String>>,
    /// F14 · small JPEG copies (base64) of the pictures the model must look at; today only Ollama takes them here
    #[serde(default)]
    pub images: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkspaceFileOpRequest {
    pub op: String,
    pub rel_path: Option<String>,
    pub content: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OfficialCliBridge {
    pub id: String,
    pub name: String,
    pub installed: bool,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    /// v10.9.0: where it was found: «path» (installed CLI) or «desktop_app» (the copy Claude Desktop / Codex Desktop bring inside)
    #[serde(default)]
    pub source: Option<String>,
    /// v10.9.0: true signed in, false installed but not signed in, absent when the CLI cannot say
    #[serde(default)]
    pub signed_in: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OfficialCliRunResult {
    pub ok: bool,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub cloud_credits_charged: u32,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CustomMcpServer {
    pub id: String,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub preset: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CustomMcpTestResult {
    pub ok: bool,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GithubRepoLink {
    pub id: String,
    pub url: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub local_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LocalSkill {
    pub id: String,
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppUpdateInfo {
    pub current_version: String,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub available: Option<bool>,
    #[serde(default)]
    pub latest_version: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub pub_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdateStatusEvent {
    pub phase: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub progress: Option<f64>,
    #[serde(default)]
    pub message: Option<String>,
}

fn now_iso_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant algorithm)
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, minute, second
    )
}

fn default_picker_home_dir() -> Option<String> {
    #[cfg(windows)]
    let raw = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    #[cfg(not(windows))]
    let raw = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    raw.map(PathBuf::from)
        .filter(|p| p.is_dir())
        .map(|p| clean_display_path(&p))
}

fn home_fallback_dir() -> PathBuf {
    #[cfg(windows)]
    let raw = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    #[cfg(not(windows))]
    let raw = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    raw.map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(".neo")
}

fn app_data_root_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("Could not resolve app data directory: {}", e))?;
    fs::create_dir_all(&dir).map_err(|e| {
        format!(
            "Could not create app data directory ({}): {}",
            dir.display(),
            e
        )
    })?;
    Ok(dir)
}

fn permission_file_path_checked(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(app_data_root_dir(app)?.join(LOCAL_PC_PERMISSION_FILE))
}

fn permission_file_path(app: &AppHandle) -> PathBuf {
    match app.path().app_data_dir() {
        Ok(dir) => dir.join(LOCAL_PC_PERMISSION_FILE),
        Err(_) => home_fallback_dir().join(LOCAL_PC_PERMISSION_FILE),
    }
}

pub fn read_permission_at(path: &Path) -> LocalPcPermissionState {
    let mut perm = match fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str::<LocalPcPermissionState>(&raw).unwrap_or_default(),
        Err(_) => LocalPcPermissionState::default(),
    };
    perm.os = current_os();
    perm.workspace_dir = perm
        .workspace_dir
        .as_deref()
        .map(|s| clean_display_path(Path::new(s)));
    perm
}

fn persist_permission_at(
    path: &Path,
    next: &LocalPcPermissionState,
) -> Result<LocalPcPermissionState, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Could not create permission directory ({}): {}",
                parent.display(),
                e
            )
        })?;
    }
    let body = serde_json::to_string_pretty(next).map_err(|e| e.to_string())?;
    fs::write(path, &body).map_err(|e| {
        format!(
            "Could not write permission file ({}): {}",
            path.display(),
            e
        )
    })?;
    if let (Some(parent), Some(fname)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) {
        if fname == LOCAL_PC_PERMISSION_FILE {
            let alias = parent.join(PC_PERMISSION_ALIAS_FILE);
            fs::write(&alias, &body).map_err(|e| {
                format!(
                    "Could not write permission alias file ({}): {}",
                    alias.display(),
                    e
                )
            })?;
        } else if fname == PC_PERMISSION_ALIAS_FILE {
            let primary = parent.join(LOCAL_PC_PERMISSION_FILE);
            fs::write(&primary, &body).map_err(|e| {
                format!(
                    "Could not write permission file ({}): {}",
                    primary.display(),
                    e
                )
            })?;
        }
        // v10.9.1 · a copy in ~/.neo (best effort): if an update or a reinstall empties the app's data folder,
        // My PC's permission is read back from there instead of being lost
        let mirror = home_fallback_dir();
        if parent != mirror.as_path() {
            if fs::create_dir_all(&mirror).is_ok() {
                let _ = fs::write(mirror.join(LOCAL_PC_PERMISSION_FILE), &body);
                let _ = fs::write(mirror.join(PC_PERMISSION_ALIAS_FILE), &body);
            }
        }
    }
    Ok(next.clone())
}

pub fn write_permission_at(
    path: &Path,
    granted: bool,
    scope: Option<String>,
    note: Option<String>,
) -> Result<LocalPcPermissionState, String> {
    let prev = read_permission_at(path);
    let ts = now_iso_utc();
    let next = if granted {
        LocalPcPermissionState {
            granted: true,
            granted_at: Some(ts),
            revoked_at: None,
            scope: scope
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "local_pc".to_string()),
            note: note.map(|n| n.trim().to_string()).filter(|n| !n.is_empty()),
            full_access: prev.full_access,
            workspace_dir: prev.workspace_dir,
            os: current_os(),
            access: prev.access,
            roots: prev.roots,
        }
    } else {
        LocalPcPermissionState {
            granted: false,
            granted_at: prev.granted_at,
            revoked_at: Some(ts),
            scope: prev.scope,
            note: note
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty())
                .or(prev.note),
            full_access: false,
            workspace_dir: prev.workspace_dir,
            os: current_os(),
            access: prev.access,
            roots: prev.roots,
        }
    };
    persist_permission_at(path, &next)
}

pub fn write_full_access_at(
    path: &Path,
    enabled: bool,
) -> Result<LocalPcPermissionState, String> {
    let mut next = read_permission_at(path);
    next.os = current_os();
    let ts = now_iso_utc();
    if enabled {
        next.granted = true;
        if next.granted_at.is_none() {
            next.granted_at = Some(ts);
        }
        next.revoked_at = None;
        if next.scope.trim().is_empty() {
            next.scope = "local_pc".to_string();
        }
        next.full_access = true;
    } else {
        next.full_access = false;
    }
    persist_permission_at(path, &next)
}

pub fn write_workspace_dir_at(
    path: &Path,
    workspace_dir: Option<String>,
) -> Result<LocalPcPermissionState, String> {
    let mut next = read_permission_at(path);
    next.os = current_os();
    next.workspace_dir = workspace_dir
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| clean_display_path(Path::new(&s)));
    persist_permission_at(path, &next)
}

fn read_local_pc_permission(app: &AppHandle) -> LocalPcPermissionState {
    if let Ok(dir) = app.path().app_data_dir() {
        let primary = dir.join(LOCAL_PC_PERMISSION_FILE);
        if primary.exists() {
            return read_permission_at(&primary);
        }
        let alias = dir.join(PC_PERMISSION_ALIAS_FILE);
        if alias.exists() {
            return read_permission_at(&alias);
        }
    }
    let fallback_primary = home_fallback_dir().join(LOCAL_PC_PERMISSION_FILE);
    if fallback_primary.exists() {
        return read_permission_at(&fallback_primary);
    }
    let fallback_alias = home_fallback_dir().join(PC_PERMISSION_ALIAS_FILE);
    if fallback_alias.exists() {
        return read_permission_at(&fallback_alias);
    }
    LocalPcPermissionState::default()
}

#[tauri::command]
fn get_local_pc_permission(app: AppHandle) -> Result<LocalPcPermissionState, String> {
    let mut perm = read_local_pc_permission(&app);
    perm.os = current_os();
    perm.workspace_dir = perm
        .workspace_dir
        .as_deref()
        .map(|s| clean_display_path(Path::new(s)));
    Ok(perm)
}

#[tauri::command]
fn grant_local_pc_permission(
    app: AppHandle,
    scope: Option<String>,
    note: Option<String>,
) -> Result<LocalPcPermissionState, String> {
    let path = permission_file_path_checked(&app).unwrap_or_else(|_| permission_file_path(&app));
    let _ = app_data_root_dir(&app)?;
    write_permission_at(&path, true, scope, note)
}

#[tauri::command]
fn revoke_local_pc_permission(app: AppHandle) -> Result<LocalPcPermissionState, String> {
    let path = permission_file_path_checked(&app)?;
    let done = write_permission_at(&path, false, None, None)?;
    if let Some(dir) = path.parent().map(|d| d.to_path_buf()) {
        std::thread::spawn(move || jail::retire(&dir));                 // T-80: the folders NEO opened to its containers are closed again
    }
    Ok(done)
}

#[tauri::command]
fn set_local_pc_full_access(
    app: AppHandle,
    enabled: bool,
) -> Result<LocalPcPermissionState, String> {
    let path = permission_file_path_checked(&app)?;
    write_full_access_at(&path, enabled)
}

pub fn validate_external_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return Err("Invalid external URL length".to_string());
    }
    if trimmed
        .chars()
        .any(|c| matches!(c, '\r' | '\n' | '\0' | '"' | '\'' | '`'))
    {
        return Err("External URL contains unsafe characters".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|_| "Invalid external URL".to_string())?;
    match parsed.scheme() {
        "https" => {
            if parsed.host_str().map(|h| h.is_empty()).unwrap_or(true) {
                return Err("HTTPS URL missing host".to_string());
            }
            Ok(parsed.as_str().to_string())
        }
        "http" => {
            let host = parsed
                .host_str()
                .map(|h| h.to_ascii_lowercase())
                .unwrap_or_default();
            if (host == "127.0.0.1" || host == "localhost")
                && parsed.username().is_empty()
                && parsed.password().is_none()
            {
                Ok(parsed.as_str().to_string())
            } else {
                Err("Only HTTPS or local loopback HTTP URLs are allowed".to_string())
            }
        }
        _ => Err("Unsupported external URL scheme".to_string()),
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let h1 = (bytes[i + 1] as char).to_digit(16);
                let h2 = (bytes[i + 2] as char).to_digit(16);
                if let (Some(a), Some(b)) = (h1, h2) {
                    out.push(((a << 4) | b) as u8);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => {
                out.push('%');
                out.push_str(&format!("{:02X}", b));
            }
        }
    }
    out
}

pub fn parse_query_params(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let query_part = raw
        .split('#')
        .next()
        .unwrap_or("")
        .split_once('?')
        .map(|(_, q)| q)
        .unwrap_or(raw);
    for pair in query_part.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(k).trim().to_string();
        if !key.is_empty() {
            map.insert(key, percent_decode(v));
        }
    }
    map
}

pub fn extract_deep_link_urls(args: &[String]) -> Vec<String> {
    args.iter()
        .filter_map(|a| {
            let trimmed = a.trim().trim_matches('"');
            let low = trimmed.to_ascii_lowercase();
            if low.starts_with("neo://") || low.starts_with("neobrowser://") {
                Some(trimmed.to_string())
            } else {
                None
            }
        })
        .collect()
}

fn normalize_oauth_scheme(scheme: Option<String>) -> String {
    match scheme.as_deref().map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("neobrowser") => "neobrowser".to_string(),
        Some("neo") => "neo".to_string(),
        _ => {
            if browser::app_profile_value() == browser::PROFILE_BROWSER {
                "neobrowser".to_string()
            } else {
                "neo".to_string()
            }
        }
    }
}

fn generate_oauth_state() -> String {
    let seq = OAUTH_STATE_SEQ.fetch_add(1, Ordering::SeqCst) as u64;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let h1 = RandomState::new().build_hasher().finish();
    let h2 = RandomState::new().build_hasher().finish();
    format!("{:016x}{:016x}{:08x}", h1 ^ nanos, h2 ^ seq, (std::process::id() as u64) ^ (seq.wrapping_mul(0x9e3779b9)))
}

fn build_deep_link_callback_url(scheme: &str, params: &[(&str, Option<&str>)]) -> String {
    let qs: Vec<String> = params
        .iter()
        .filter_map(|(k, v)| {
            v.map(str::trim)
                .filter(|val| !val.is_empty())
                .map(|val| format!("{}={}", k, percent_encode(val)))
        })
        .collect();
    if qs.is_empty() {
        format!("{}://auth/callback", scheme)
    } else {
        format!("{}://auth/callback?{}", scheme, qs.join("&"))
    }
}

fn normalize_command_string(command: &str, args: &[String]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let c = command.trim();
    if !c.is_empty() {
        parts.push(c.to_string());
    }
    for a in args {
        let t = a.trim();
        if !t.is_empty() {
            parts.push(t.to_string());
        }
    }
    parts
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn check_destructive_command(command: &str, args: &[String]) -> Option<&'static str> {
    let full = normalize_command_string(command, args).to_lowercase();
    if full.is_empty() {
        return Some("empty command");
    }
    let tokens: Vec<&str> = full.split_whitespace().collect();
    let head = tokens.first().copied().unwrap_or("");
    let head_base = head
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(head)
        .trim_end_matches(".exe");

    // 1. Recursive root/drive/home deletion (`rm -rf /`, `rmdir /s /q C:\`, `del /f /s /q C:\`)
    if head_base == "rm" {
        let has_recursive = tokens.iter().any(|t| {
            *t == "--recursive"
                || (t.starts_with('-') && !t.starts_with("--") && (t.contains('r') || t.contains('R')))
        });
        let has_force = tokens.iter().any(|t| {
            *t == "--force" || (t.starts_with('-') && !t.starts_with("--") && t.contains('f'))
        });
        let targets_root = tokens.iter().any(|t| {
            matches!(
                *t,
                "/" | "/*" | "~" | "~/*" | "c:\\" | "c:/" | "c:\\*" | "c:/*" | "d:\\" | "d:/" | "--no-preserve-root"
            )
        });
        if (has_recursive && has_force && targets_root) || full.contains("--no-preserve-root") {
            return Some("destructive root or drive deletion (rm)");
        }
    }
    if matches!(head_base, "rmdir" | "rd" | "del" | "erase") {
        let touches_root = tokens.iter().any(|t| {
            matches!(*t, "\\" | "/" | "c:\\" | "c:/" | "c:\\*" | "c:/*" | "d:\\" | "d:/")
        });
        let recursive_flag = tokens.iter().any(|t| matches!(*t, "/s" | "/q" | "/f"));
        if touches_root && recursive_flag {
            return Some("destructive recursive drive deletion");
        }
    }

    // 2. Disk / partition formatting and raw device writes
    if head_base == "format" && tokens.iter().any(|t| t.ends_with(':') || t.starts_with("/dev/")) {
        return Some("disk format command");
    }
    if head_base.starts_with("mkfs")
        || matches!(head_base, "diskpart" | "fdisk" | "parted" | "format-volume" | "clear-disk" | "remove-partition")
    {
        return Some("disk partitioning or formatting command");
    }
    if head_base == "dd" && (full.contains("of=/dev/") || full.contains("of=\\\\.\\physicaldrive")) {
        return Some("raw disk overwrite (dd)");
    }

    // 3. Registry hive wipes
    if head_base == "reg" && tokens.get(1) == Some(&"delete") {
        let targets_hive = full.contains("hklm")
            || full.contains("hkcu")
            || full.contains("hkcr")
            || full.contains("hkey_local_machine")
            || full.contains("hkey_current_user");
        if targets_hive {
            return Some("Windows registry hive deletion");
        }
    }
    if (head_base == "remove-item" || head_base == "ri")
        && (full.contains("hklm:") || full.contains("hkcu:"))
    {
        return Some("PowerShell registry hive deletion");
    }

    // 4. Boot config wipe, cipher free-space wipe, fork bombs, shutdown
    if (head_base == "bcdedit" && full.contains("/delete"))
        || (head_base == "cipher" && full.contains("/w:"))
        || full.contains(":(){")
        || matches!(head_base, "shutdown" | "reboot" | "halt" | "stop-computer" | "restart-computer")
    {
        return Some("destructive system power or boot command");
    }

    // Also catch destructive commands invoked through sub-shells (e.g. `cmd /C rm -rf /`, `powershell -Command Clear-Disk ...`)
    if full.contains("rm -rf /")
        || full.contains("rm -fr /")
        || full.contains("rm -rf /*")
        || full.contains("rm -rf c:\\")
        || full.contains("rm -rf c:/")
        || full.contains("format c:")
        || full.contains("format d:")
        || full.contains("format-volume")
        || full.contains("clear-disk")
        || full.contains("remove-partition")
        || full.contains("diskpart")
        || full.contains("mkfs.")
        || full.contains("reg delete hklm")
        || full.contains("reg delete hkcu")
        || full.contains("reg delete hkcr")
        || full.contains("remove-item hklm:")
        || full.contains("remove-item hkcu:")
    {
        return Some("destructive system command pattern");
    }

    None
}

pub fn command_requires_confirmation(command: &str, args: &[String]) -> Option<&'static str> {
    let full = normalize_command_string(command, args).to_lowercase();
    let tokens: Vec<&str> = full.split_whitespace().collect();
    let head = tokens.first().copied().unwrap_or("");
    let head_base = head
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(head)
        .trim_end_matches(".exe");

    if head_base == "git" && tokens.get(1) == Some(&"push") {
        return Some("Pushing commits to a remote repository affects shared external state");
    }
    if matches!(head_base, "npm" | "pnpm" | "yarn" | "cargo") && tokens.get(1) == Some(&"publish") {
        return Some("Publishing a package to a public registry is irreversible");
    }
    if head_base == "twine" && tokens.get(1) == Some(&"upload") {
        return Some("Uploading a package to an external registry is irreversible");
    }
    if head_base == "gh"
        && matches!(tokens.get(1), Some(&"release") | Some(&"pr"))
        && matches!(tokens.get(2), Some(&"create") | Some(&"merge"))
    {
        return Some("Creating or merging external GitHub releases/PRs affects external collaborators");
    }
    if (head_base == "wrangler" && tokens.contains(&"deploy"))
        || (head_base == "vercel" && tokens.contains(&"--prod"))
        || (head_base == "netlify" && tokens.contains(&"deploy"))
        || (matches!(head_base, "fly" | "flyctl") && tokens.get(1) == Some(&"deploy"))
        || (head_base == "terraform" && matches!(tokens.get(1), Some(&"apply") | Some(&"destroy")))
        || (head_base == "kubectl" && matches!(tokens.get(1), Some(&"apply") | Some(&"delete")))
    {
        return Some("Deploying or mutating external production infrastructure requires confirmation");
    }
    if matches!(head_base, "curl" | "invoke-webrequest" | "invoke-restmethod" | "irm" | "iwr") {
        let mutating = full.contains(" -x post")
            || full.contains(" -x put")
            || full.contains(" -x delete")
            || full.contains(" --request post")
            || full.contains(" --request delete")
            || full.contains(" -method post")
            || full.contains(" -method put")
            || full.contains(" -method delete")
            || full.contains(" --data")
            || full.contains(" -d ");
        if mutating {
            return Some("Sending an external mutating HTTP request requires confirmation");
        }
    }
    if matches!(head_base, "sendmail" | "msmtp") {
        return Some("Sending external email requires confirmation");
    }
    if matches!(head_base, "scp" | "rsync") && tokens.iter().skip(1).any(|t| t.contains('@') && t.contains(':')) {
        return Some("Transferring files to a remote host requires confirmation");
    }
    None
}

async fn detect_cli_tool(bins: &[&str], arg: &str) -> Value {
    for &bin in bins {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.arg(arg);
        #[cfg(windows)]
        {
            cmd.creation_flags(0x08000000);
        }
        let res = tokio::time::timeout(Duration::from_millis(800), cmd.output()).await;
        if let Ok(Ok(out)) = res {
            if out.status.success() {
                let raw = String::from_utf8_lossy(&out.stdout);
                let alt = String::from_utf8_lossy(&out.stderr);
                let line = raw
                    .lines()
                    .chain(alt.lines())
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .unwrap_or("")
                    .chars()
                    .take(120)
                    .collect::<String>();
                return json!({
                    "connected": true,
                    "version": line,
                    "command": bin,
                });
            }
        }
    }
    json!({
        "connected": false,
        "version": "",
        "command": bins.first().copied().unwrap_or(""),
    })
}

fn mask_secret(raw: &str) -> String {
    let trimmed = raw.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() > 8 {
        let prefix: String = chars[..4].iter().collect();
        let suffix: String = chars[chars.len() - 4..].iter().collect();
        format!("{}••••{}", prefix, suffix)
    } else if !chars.is_empty() {
        "••••".to_string()
    } else {
        String::new()
    }
}

fn read_keyring(provider: &str) -> Option<String> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, provider).ok()?;
    match entry.get_password() {
        Ok(val) if !val.trim().is_empty() => Some(val.trim().to_string()),
        _ => None,
    }
}

#[tauri::command]
fn save_local_key(provider: String, api_key: String) -> Result<bool, String> {
    let p = provider.trim();
    let k = api_key.trim();
    if p.is_empty() || k.is_empty() {
        return Err("Provider and API key are required".to_string());
    }
    let entry = keyring::Entry::new(KEYRING_SERVICE, p).map_err(|e| e.to_string())?;
    entry.set_password(k).map_err(|e| e.to_string())?;
    Ok(true)
}

#[tauri::command]
fn delete_local_key(provider: String) -> Result<bool, String> {
    let p = provider.trim();
    if p.is_empty() {
        return Ok(false);
    }
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, p) {
        let _ = entry.delete_credential();
    }
    Ok(true)
}

#[tauri::command]
fn list_local_keys_status() -> Result<Value, String> {
    let mut map = serde_json::Map::new();
    for &pid in KNOWN_PROVIDERS {
        if let Some(secret) = read_keyring(pid) {
            let masked = mask_secret(&secret);
            let base_id = pid.split(':').next().unwrap_or(pid);
            map.insert(
                base_id.to_string(),
                json!({
                    "configured": true,
                    "masked": masked,
                }),
            );
        } else {
            let base_id = pid.split(':').next().unwrap_or(pid);
            if !map.contains_key(base_id) {
                map.insert(
                    base_id.to_string(),
                    json!({
                        "configured": false,
                        "masked": "",
                    }),
                );
            }
        }
    }
    Ok(Value::Object(map))
}

fn find_in_path(bins: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for &bin in bins {
            #[cfg(windows)]
            {
                if Path::new(bin).extension().is_none() {                 // before the bare name: npm also brings one for Linux
                    for ext in ["exe", "cmd", "bat"] {
                        let cand = dir.join(format!("{}.{}", bin, ext));
                        if cand.is_file() {
                            return Some(cand);
                        }
                    }
                }
            }
            let direct = dir.join(bin);
            if direct.is_file() {
                return Some(direct);
            }
        }
    }
    None
}

fn first_existing_path(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates.iter().find(|p| p.exists()).cloned()
}

fn push_env_path(out: &mut Vec<PathBuf>, var: &str, rel: &str) {
    if let Some(base) = std::env::var_os(var) {
        let p = PathBuf::from(base).join(rel);
        out.push(p);
    }
}

fn find_glob_subdir_binary(base: &Path, dir_prefix: Option<&str>, rel_candidates: &[&str]) -> Option<(PathBuf, Option<String>)> {
    let entries = fs::read_dir(base).ok()?;
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            if !p.is_dir() {
                return false;
            }
            if let Some(pref) = dir_prefix {
                p.file_name()
                    .map(|n| n.to_string_lossy().to_ascii_lowercase().starts_with(pref))
                    .unwrap_or(false)
            } else {
                true
            }
        })
        .collect();
    dirs.sort();
    dirs.reverse();
    for dir in dirs {
        for rel in rel_candidates {
            let cand = dir.join(rel);
            if cand.exists() {
                let ver = dir.file_name().map(|n| n.to_string_lossy().to_string());
                return Some((cand, ver));
            }
        }
    }
    None
}

fn detect_blender_path() -> Option<(PathBuf, Option<String>)> {
    if let Some(p) = find_in_path(&["blender"]) {
        return Some((p, None));
    }
    #[cfg(windows)]
    {
        for var in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Some(base) = std::env::var_os(var) {
                let root = PathBuf::from(&base);
                for sub in ["Blender Foundation", r"Programs\Blender Foundation"] {
                    let bdir = root.join(sub);
                    if let Some(hit) = find_glob_subdir_binary(&bdir, None, &["blender.exe"]) {
                        return Some(hit);
                    }
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let mut cands = vec![PathBuf::from("/Applications/Blender.app"), PathBuf::from("/opt/homebrew/bin/blender")];
        push_env_path(&mut cands, "HOME", "Applications/Blender.app");
        if let Some(p) = first_existing_path(&cands) {
            return Some((p, None));
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut cands = vec![
            PathBuf::from("/usr/bin/blender"),
            PathBuf::from("/usr/local/bin/blender"),
            PathBuf::from("/snap/bin/blender"),
        ];
        push_env_path(&mut cands, "HOME", ".local/bin/blender");
        if let Some(p) = first_existing_path(&cands) {
            return Some((p, None));
        }
    }
    None
}

/// 17-dic «no fingir»: the browser NEO renders its own pages with (`render.page`): Edge first, which every Windows has, then Chrome.
/// Only its program: it always runs with an empty profile of its own, offline, never with the person's profile or sessions.
pub fn find_local_browser() -> Option<(String, PathBuf)> {
    for id in ["msedge", "chrome"] {
        let Some(spec) = LOCAL_TOOL_CATALOG.iter().find(|s| s.id == id) else { continue };
        if let (Some(p), _) = probe_spec_path(spec) {
            #[cfg(target_os = "macos")]
            let p = if p.extension().map(|e| e == "app").unwrap_or(false) {
                p.join("Contents/MacOS").join(if id == "msedge" { "Microsoft Edge" } else { "Google Chrome" })
            } else {
                p
            };
            if p.is_file() {
                return Some((id.to_string(), p));
            }
        }
    }
    None
}

#[allow(dead_code)]
struct LocalToolSpec {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    bins: &'static [&'static str],
    win_localappdata: &'static [&'static str],
    win_program_files: &'static [&'static str],
    win_appdata: &'static [&'static str],
    win_userprofile: &'static [&'static str],
    macos_paths: &'static [&'static str],
    linux_paths: &'static [&'static str],
    replaces_cloud: &'static [&'static str],
}

const LOCAL_TOOL_CATALOG: &[LocalToolSpec] = &[
    LocalToolSpec {
        id: "hyperframes",
        name: "Hyperframes",
        category: "video",
        bins: &["hyperframes", "hyperframes-cli"],
        win_localappdata: &[r"Programs\Hyperframes\Hyperframes.exe", r"Hyperframes\Hyperframes.exe"],
        win_program_files: &[r"Hyperframes\Hyperframes.exe"],
        win_appdata: &[r"npm\hyperframes.cmd", r"npm\hyperframes"],
        win_userprofile: &[r".hyperframes\bin\hyperframes.exe", r".local\bin\hyperframes.exe"],
        macos_paths: &["/Applications/Hyperframes.app", "/opt/homebrew/bin/hyperframes", "/usr/local/bin/hyperframes"],
        linux_paths: &["/usr/bin/hyperframes", "/usr/local/bin/hyperframes", "/opt/hyperframes/hyperframes"],
        replaces_cloud: &["video_generation", "motion_graphics"],
    },
    LocalToolSpec {
        id: "capcut",
        name: "CapCut",
        category: "video",
        bins: &["capcut", "CapCut"],
        win_localappdata: &[r"CapCut\Apps\CapCut.exe", r"CapCut\CapCut.exe", r"Programs\CapCut\CapCut.exe"],
        win_program_files: &[r"CapCut\CapCut.exe"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/CapCut.app"],
        linux_paths: &["/usr/bin/capcut", "/usr/local/bin/capcut"],
        replaces_cloud: &["video_editing", "subtitles", "short_form_video"],
    },
    LocalToolSpec {
        id: "blender",
        name: "Blender",
        category: "3d",
        bins: &["blender"],
        win_localappdata: &[],
        win_program_files: &[],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/Blender.app", "/opt/homebrew/bin/blender"],
        linux_paths: &["/usr/bin/blender", "/usr/local/bin/blender", "/snap/bin/blender"],
        replaces_cloud: &["3d_rendering", "3d_modeling", "motion_3d"],
    },
    LocalToolSpec {
        id: "wireflow_mcp",
        name: "Wireflow MCP",
        category: "mcp",
        bins: &["wireflow-mcp", "wireflow_mcp", "wireflow"],
        win_localappdata: &[r"Programs\Wireflow\wireflow-mcp.exe", r"Wireflow\wireflow-mcp.exe"],
        win_program_files: &[r"Wireflow\wireflow-mcp.exe"],
        win_appdata: &[r"npm\wireflow-mcp.cmd", r"npm\wireflow-mcp"],
        win_userprofile: &[r".wireflow\wireflow-mcp.exe", r".local\bin\wireflow-mcp.exe"],
        macos_paths: &["/Applications/Wireflow.app", "/opt/homebrew/bin/wireflow-mcp", "/usr/local/bin/wireflow-mcp"],
        linux_paths: &["/usr/bin/wireflow-mcp", "/usr/local/bin/wireflow-mcp"],
        replaces_cloud: &["workflow_mcp", "local_orchestration"],
    },
    LocalToolSpec {
        id: "ffmpeg",
        name: "FFmpeg",
        category: "media",
        bins: &["ffmpeg"],
        win_localappdata: &[r"Microsoft\WinGet\Links\ffmpeg.exe"],
        win_program_files: &[r"ffmpeg\bin\ffmpeg.exe"],
        win_appdata: &[],
        win_userprofile: &[r"scoop\shims\ffmpeg.exe"],
        macos_paths: &["/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg"],
        linux_paths: &["/usr/bin/ffmpeg", "/usr/local/bin/ffmpeg"],
        replaces_cloud: &["audio_video_transcode", "media_processing"],
    },
    LocalToolSpec {
        id: "davinci_resolve",
        name: "DaVinci Resolve",
        category: "video",
        bins: &["resolve", "davinci-resolve"],
        win_localappdata: &[],
        win_program_files: &[r"Blackmagic Design\DaVinci Resolve\Resolve.exe"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/DaVinci Resolve/DaVinci Resolve.app", "/Applications/DaVinci Resolve.app"],
        linux_paths: &["/opt/resolve/bin/resolve", "/usr/bin/resolve"],
        replaces_cloud: &["video_color_grading", "video_editing"],
    },
    LocalToolSpec {
        id: "obs",
        name: "OBS Studio",
        category: "video",
        bins: &["obs", "obs64"],
        win_localappdata: &[],
        win_program_files: &[r"obs-studio\bin\64bit\obs64.exe"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/OBS.app"],
        linux_paths: &["/usr/bin/obs", "/usr/local/bin/obs"],
        replaces_cloud: &["screen_recording", "streaming"],
    },
    LocalToolSpec {
        id: "godot",
        name: "Godot Engine",
        category: "gamedev",
        bins: &["godot", "godot4"],
        win_localappdata: &[r"Microsoft\WinGet\Links\godot.exe"],
        win_program_files: &[r"Godot\Godot.exe"],
        win_appdata: &[],
        win_userprofile: &[r"scoop\shims\godot.exe"],
        macos_paths: &["/Applications/Godot.app", "/opt/homebrew/bin/godot"],
        linux_paths: &["/usr/bin/godot", "/usr/local/bin/godot"],
        replaces_cloud: &["game_engine_builds"],
    },
    LocalToolSpec {
        id: "unity",
        name: "Unity",
        category: "gamedev",
        bins: &["unity", "unity-hub", "unityhub"],
        win_localappdata: &[],
        win_program_files: &[r"Unity Hub\Unity Hub.exe", r"Unity\Hub\Editor"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/Unity Hub.app", "/Applications/Unity/Unity.app"],
        linux_paths: &["/usr/bin/unityhub", "/usr/local/bin/unityhub"],
        replaces_cloud: &["3d_game_engine"],
    },
    LocalToolSpec {
        id: "unreal",
        name: "Unreal Engine",
        category: "gamedev",
        bins: &["UnrealEditor", "UE4Editor"],
        win_localappdata: &[],
        win_program_files: &[],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/Unreal Engine.app", "/Users/Shared/Epic Games"],
        linux_paths: &["/usr/local/bin/UnrealEditor"],
        replaces_cloud: &["aaa_3d_rendering"],
    },
    LocalToolSpec {
        id: "gimp",
        name: "GIMP",
        category: "image",
        bins: &["gimp", "gimp-2.10"],
        win_localappdata: &[r"Programs\GIMP 2\bin\gimp-2.10.exe", r"Programs\GIMP 3\bin\gimp-3.exe"],
        win_program_files: &[r"GIMP 2\bin\gimp-2.10.exe", r"GIMP 3\bin\gimp-3.exe"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/GIMP.app", "/Applications/GIMP-2.10.app"],
        linux_paths: &["/usr/bin/gimp", "/usr/local/bin/gimp"],
        replaces_cloud: &["image_editing"],
    },
    LocalToolSpec {
        id: "inkscape",
        name: "Inkscape",
        category: "design",
        bins: &["inkscape"],
        win_localappdata: &[],
        win_program_files: &[r"Inkscape\bin\inkscape.exe"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/Inkscape.app", "/opt/homebrew/bin/inkscape"],
        linux_paths: &["/usr/bin/inkscape", "/usr/local/bin/inkscape"],
        replaces_cloud: &["vector_design", "svg_export"],
    },
    LocalToolSpec {
        id: "audacity",
        name: "Audacity",
        category: "audio",
        bins: &["audacity"],
        win_localappdata: &[r"Programs\Audacity\Audacity.exe"],
        win_program_files: &[r"Audacity\Audacity.exe"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/Audacity.app"],
        linux_paths: &["/usr/bin/audacity", "/usr/local/bin/audacity"],
        replaces_cloud: &["audio_editing", "podcast_mastering"],
    },
    LocalToolSpec {
        id: "imagemagick",
        name: "ImageMagick",
        category: "image",
        bins: &["magick"],
        win_localappdata: &[],
        win_program_files: &[],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/opt/homebrew/bin/magick", "/usr/local/bin/magick"],
        linux_paths: &["/usr/bin/magick", "/usr/local/bin/magick"],
        replaces_cloud: &["image_resize", "image_conversion"],
    },
    LocalToolSpec {
        id: "yt_dlp",
        name: "yt-dlp",
        category: "media",
        bins: &["yt-dlp", "yt_dlp"],
        win_localappdata: &[r"Microsoft\WinGet\Links\yt-dlp.exe"],
        win_program_files: &[],
        win_appdata: &[],
        win_userprofile: &[r".local\bin\yt-dlp.exe", r"scoop\shims\yt-dlp.exe"],
        macos_paths: &["/opt/homebrew/bin/yt-dlp", "/usr/local/bin/yt-dlp"],
        linux_paths: &["/usr/bin/yt-dlp", "/usr/local/bin/yt-dlp"],
        replaces_cloud: &["media_download", "transcript_fetch"],
    },
    LocalToolSpec {
        id: "playwright",
        name: "Playwright",
        category: "browser",
        bins: &["playwright"],
        win_localappdata: &["ms-playwright"],
        win_program_files: &[],
        win_appdata: &[r"npm\playwright.cmd"],
        win_userprofile: &[],
        macos_paths: &["/opt/homebrew/bin/playwright", "/usr/local/bin/playwright"],
        linux_paths: &["/usr/bin/playwright", "/usr/local/bin/playwright"],
        replaces_cloud: &["browser_automation", "headless_scraping"],
    },
    LocalToolSpec {
        id: "python",
        name: "Python",
        category: "runtime",
        bins: &["python", "python3", "py"],
        win_localappdata: &[r"Programs\Python\Launcher\py.exe"],
        win_program_files: &[],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/opt/homebrew/bin/python3", "/usr/bin/python3"],
        linux_paths: &["/usr/bin/python3", "/usr/local/bin/python3"],
        replaces_cloud: &["cloud_sandbox"],
    },
    LocalToolSpec {
        id: "node",
        name: "Node.js",
        category: "runtime",
        bins: &["node"],
        win_localappdata: &[r"Programs\nodejs\node.exe"],
        win_program_files: &[r"nodejs\node.exe"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/opt/homebrew/bin/node", "/usr/local/bin/node"],
        linux_paths: &["/usr/bin/node", "/usr/local/bin/node"],
        replaces_cloud: &["cloud_sandbox"],
    },
    LocalToolSpec {
        id: "git",
        name: "Git",
        category: "dev",
        bins: &["git"],
        win_localappdata: &[r"Programs\Git\cmd\git.exe"],
        win_program_files: &[r"Git\cmd\git.exe"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/opt/homebrew/bin/git", "/usr/bin/git"],
        linux_paths: &["/usr/bin/git", "/usr/local/bin/git"],
        replaces_cloud: &["cloud_sandbox"],
    },
    LocalToolSpec {
        id: "docker",
        name: "Docker",
        category: "container",
        bins: &["docker"],
        win_localappdata: &[],
        win_program_files: &[r"Docker\Docker\resources\bin\docker.exe"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/Docker.app", "/opt/homebrew/bin/docker"],
        linux_paths: &["/usr/bin/docker", "/usr/local/bin/docker"],
        replaces_cloud: &["cloud_sandbox"],
    },
    LocalToolSpec {
        id: "cargo",
        name: "Cargo (Rust)",
        category: "dev",
        bins: &["cargo"],
        win_localappdata: &[],
        win_program_files: &[],
        win_appdata: &[],
        win_userprofile: &[r".cargo\bin\cargo.exe"],
        macos_paths: &["/opt/homebrew/bin/cargo", "/usr/local/bin/cargo"],
        linux_paths: &["/usr/bin/cargo", "/usr/local/bin/cargo"],
        replaces_cloud: &["cloud_sandbox"],
    },
    LocalToolSpec {
        id: "vscode",
        name: "VS Code",
        category: "editor",
        bins: &["code.cmd", "code"],
        win_localappdata: &[r"Programs\Microsoft VS Code\Code.exe"],
        win_program_files: &[r"Microsoft VS Code\Code.exe"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/Visual Studio Code.app"],
        linux_paths: &["/usr/bin/code", "/usr/local/bin/code"],
        replaces_cloud: &["cloud_ide"],
    },
    LocalToolSpec {
        id: "chrome",
        name: "Google Chrome",
        category: "browser",
        bins: &["google-chrome", "chromium", "chromium-browser"],
        win_localappdata: &[r"Google\Chrome\Application\chrome.exe"],
        win_program_files: &[r"Google\Chrome\Application\chrome.exe"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/Google Chrome.app"],
        linux_paths: &["/usr/bin/google-chrome", "/usr/bin/chromium"],
        replaces_cloud: &["cloud_browser"],
    },
    LocalToolSpec {
        id: "msedge",
        name: "Microsoft Edge",
        category: "browser",
        bins: &["microsoft-edge"],
        win_localappdata: &[r"Microsoft\Edge\Application\msedge.exe"],
        win_program_files: &[r"Microsoft\Edge\Application\msedge.exe"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/Microsoft Edge.app"],
        linux_paths: &["/usr/bin/microsoft-edge"],
        replaces_cloud: &["cloud_browser"],
    },
    LocalToolSpec {
        id: "ollama",
        name: "Ollama",
        category: "ai",
        bins: &["ollama"],
        win_localappdata: &[r"Programs\Ollama\ollama.exe"],
        win_program_files: &[r"Ollama\ollama.exe"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/Ollama.app", "/opt/homebrew/bin/ollama"],
        linux_paths: &["/usr/local/bin/ollama", "/usr/bin/ollama"],
        replaces_cloud: &["llm_inference", "local_chat"],
    },
    LocalToolSpec {
        id: "lmstudio",
        name: "LM Studio",
        category: "ai",
        bins: &[],
        win_localappdata: &[r"Programs\LM Studio\LM Studio.exe", r"LM-Studio\LM Studio.exe"],
        win_program_files: &[r"LM Studio\LM Studio.exe"],
        win_appdata: &[],
        win_userprofile: &[],
        macos_paths: &["/Applications/LM Studio.app"],
        linux_paths: &["/usr/local/bin/lmstudio"],
        replaces_cloud: &["llm_inference", "local_chat"],
    },
    LocalToolSpec {
        id: "comfyui",
        name: "ComfyUI",
        category: "ai",
        bins: &[],
        win_localappdata: &[r"Programs\@comfyorgcomfyui-electron\ComfyUI.exe"],
        win_program_files: &[],
        win_appdata: &[],
        win_userprofile: &[r"ComfyUI\main.py"],
        macos_paths: &["/Applications/ComfyUI.app"],
        linux_paths: &["/usr/local/bin/comfyui"],
        replaces_cloud: &["image_generation", "video_generation"],
    },
];

fn probe_spec_path(spec: &LocalToolSpec) -> (Option<PathBuf>, Option<String>) {
    if spec.id == "blender" {
        return detect_blender_path()
            .map(|(p, v)| (Some(p), v))
            .unwrap_or((None, None));
    }
    if !spec.bins.is_empty() {
        if let Some(p) = find_in_path(spec.bins) {
            return (Some(p), None);
        }
    }
    let mut cands: Vec<PathBuf> = Vec::new();
    #[cfg(windows)]
    {
        for rel in spec.win_localappdata {
            push_env_path(&mut cands, "LOCALAPPDATA", rel);
        }
        for rel in spec.win_program_files {
            push_env_path(&mut cands, "ProgramFiles", rel);
            push_env_path(&mut cands, "ProgramW6432", rel);
            push_env_path(&mut cands, "ProgramFiles(x86)", rel);
        }
        for rel in spec.win_appdata {
            push_env_path(&mut cands, "APPDATA", rel);
        }
        for rel in spec.win_userprofile {
            push_env_path(&mut cands, "USERPROFILE", rel);
        }
        if spec.id == "imagemagick" {
            for var in ["ProgramFiles", "ProgramW6432"] {
                if let Some(base) = std::env::var_os(var) {
                    if let Some((p, v)) = find_glob_subdir_binary(Path::new(&base), Some("imagemagick"), &["magick.exe"]) {
                        return (Some(p), v);
                    }
                }
            }
        } else if spec.id == "unreal" {
            for var in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
                if let Some(base) = std::env::var_os(var) {
                    let epic = PathBuf::from(base).join("Epic Games");
                    if let Some((p, v)) = find_glob_subdir_binary(&epic, Some("ue_"), &[r"Engine\Binaries\Win64\UnrealEditor.exe"]) {
                        return (Some(p), v);
                    }
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        for p in spec.macos_paths {
            cands.push(PathBuf::from(p));
        }
        for bin in spec.bins {
            cands.push(PathBuf::from("/opt/homebrew/bin").join(bin));
            cands.push(PathBuf::from("/usr/local/bin").join(bin));
        }
        if let Some(base) = spec.macos_paths.first().and_then(|s| s.strip_prefix("/Applications/")) {
            push_env_path(&mut cands, "HOME", &format!("Applications/{}", base));
        }
        if spec.id == "playwright" {
            push_env_path(&mut cands, "HOME", "Library/Caches/ms-playwright");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for p in spec.linux_paths {
            cands.push(PathBuf::from(p));
        }
        for bin in spec.bins {
            cands.push(PathBuf::from("/usr/bin").join(bin));
            cands.push(PathBuf::from("/usr/local/bin").join(bin));
            push_env_path(&mut cands, "HOME", &format!(".local/bin/{}", bin));
        }
        if spec.id == "playwright" {
            push_env_path(&mut cands, "HOME", ".cache/ms-playwright");
        }
    }
    (first_existing_path(&cands), None)
}

pub fn collect_local_tools_catalog_sync() -> Vec<DetectedTool> {
    LOCAL_TOOL_CATALOG
        .iter()
        .map(|spec| {
            let (path_opt, ver_opt) = probe_spec_path(spec);
            let installed = path_opt.is_some();
            DetectedTool {
                id: spec.id.to_string(),
                name: spec.name.to_string(),
                category: spec.category.to_string(),
                installed,
                command: spec.bins.first().copied().map(str::to_string),
                path: path_opt.map(|p| clean_display_path(&p)),
                version: ver_opt,
                url: None,
                replaces_cloud: spec.replaces_cloud.iter().map(|s| (*s).to_string()).collect(),
            }
        })
        .collect()
}

async fn detect_cli_detected(
    id: &str,
    name: &str,
    category: &str,
    bins: &[&str],
    arg: &str,
    extra_paths: &[PathBuf],
) -> (Value, Option<DetectedTool>) {
    let val = detect_cli_tool(bins, arg).await;
    let connected = val.get("connected").and_then(|v| v.as_bool()).unwrap_or(false);
    if connected {
        let cmd_used = val
            .get("command")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let ver = val
            .get("version")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let resolved_path = find_in_path(bins)
            .or_else(|| first_existing_path(extra_paths))
            .map(|p| clean_display_path(&p));
        return (
            val,
            Some(DetectedTool {
                id: id.to_string(),
                name: name.to_string(),
                category: category.to_string(),
                installed: true,
                command: cmd_used,
                path: resolved_path,
                version: ver,
                url: None,
                replaces_cloud: Vec::new(),
            }),
        );
    }
    if let Some(p) = first_existing_path(extra_paths) {
        return (
            val,
            Some(DetectedTool {
                id: id.to_string(),
                name: name.to_string(),
                category: category.to_string(),
                installed: true,
                command: bins.first().copied().map(str::to_string),
                path: Some(clean_display_path(&p)),
                version: None,
                url: None,
                replaces_cloud: Vec::new(),
            }),
        );
    }
    (val, None)
}

#[tauri::command]
async fn probe_local_compute(app: AppHandle, state: State<'_, DesktopState>) -> Result<Value, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(600))
        .build()
        .map_err(|e| e.to_string())?;

    let mut ollama_ok = false;
    let mut ollama_models: Vec<String> = Vec::new();
    if let Ok(resp) = client.get("http://127.0.0.1:11434/api/tags").send().await {
        if resp.status().is_success() {
            ollama_ok = true;
            if let Ok(body) = resp.json::<Value>().await {
                if let Some(arr) = body.get("models").and_then(|m| m.as_array()) {
                    for item in arr {
                        if let Some(name) = item.get("name").and_then(|n| n.as_str()) {
                            ollama_models.push(name.to_string());
                        }
                    }
                }
            }
        }
    }

    // v10.9.0 · what each local model really can do (Ollama reports "capabilities": completion, vision, tools …)
    let mut ollama_caps = serde_json::Map::new();
    for name in ollama_models.iter().take(12) {
        if let Ok(resp) = client.post("http://127.0.0.1:11434/api/show").json(&json!({ "model": name })).send().await {
            if let Ok(body) = resp.json::<Value>().await {
                let caps = body.get("capabilities").cloned().unwrap_or_else(|| json!([]));
                ollama_caps.insert(name.clone(), caps);
            }
        }
    }

    let lmstudio_ok = match client.get("http://127.0.0.1:1234/v1/models").send().await {
        Ok(r) => r.status().is_success(),
        Err(_) => false,
    };

    let comfy_ok = match client.get("http://127.0.0.1:8188/system_stats").send().await {
        Ok(r) => r.status().is_success(),
        Err(_) => false,
    };

    let mut cargo_paths = Vec::new();
    push_env_path(&mut cargo_paths, "USERPROFILE", r".cargo\bin\cargo.exe");
    push_env_path(&mut cargo_paths, "HOME", ".cargo/bin/cargo");

    let mut docker_paths = Vec::new();
    #[cfg(windows)]
    push_env_path(&mut docker_paths, "ProgramFiles", r"Docker\Docker\resources\bin\docker.exe");
    #[cfg(target_os = "macos")]
    docker_paths.push(PathBuf::from("/Applications/Docker.app"));

    let mut ollama_paths = Vec::new();
    push_env_path(&mut ollama_paths, "LOCALAPPDATA", r"Programs\Ollama\ollama.exe");
    #[cfg(target_os = "macos")]
    ollama_paths.push(PathBuf::from("/Applications/Ollama.app"));
    #[cfg(all(unix, not(target_os = "macos")))]
    ollama_paths.push(PathBuf::from("/usr/local/bin/ollama"));

    let (py_res, node_res, git_res, ffmpeg_res, docker_res, cargo_res, ollama_cli_res) = tokio::join!(
        detect_cli_detected("python", "Python", "runtime", &["python", "python3", "py"], "--version", &[]),
        detect_cli_detected("node", "Node.js", "runtime", &["node"], "--version", &[]),
        detect_cli_detected("git", "Git", "dev", &["git"], "--version", &[]),
        detect_cli_detected("ffmpeg", "FFmpeg", "media", &["ffmpeg"], "-version", &[]),
        detect_cli_detected("docker", "Docker", "container", &["docker"], "--version", &docker_paths),
        detect_cli_detected("cargo", "Cargo (Rust)", "dev", &["cargo"], "--version", &cargo_paths),
        detect_cli_detected("ollama", "Ollama", "ai", &["ollama"], "--version", &ollama_paths),
    );

    let cli_by_id: HashMap<&str, &DetectedTool> = [
        ("python", py_res.1.as_ref()),
        ("node", node_res.1.as_ref()),
        ("git", git_res.1.as_ref()),
        ("ffmpeg", ffmpeg_res.1.as_ref()),
        ("docker", docker_res.1.as_ref()),
        ("cargo", cargo_res.1.as_ref()),
        ("ollama", ollama_cli_res.1.as_ref()),
    ]
    .into_iter()
    .filter_map(|(k, v)| v.map(|t| (k, t)))
    .collect();

    let wf_endpoint = read_keyring("wireflow_mcp_url");
    let wf_token = read_keyring("wireflow_mcp");
    let wf_configured = wf_endpoint.is_some() || wf_token.is_some();

    let mut catalog = collect_local_tools_catalog_sync();
    let mut wf_installed = false;
    for tool in &mut catalog {
        if let Some(cli) = cli_by_id.get(tool.id.as_str()) {
            tool.installed = true;
            if cli.command.is_some() {
                tool.command = cli.command.clone();
            }
            if cli.path.is_some() {
                tool.path = cli.path.clone();
            }
            if cli.version.is_some() {
                tool.version = cli.version.clone();
            }
        }
        match tool.id.as_str() {
            "ollama" => {
                if ollama_ok {
                    tool.installed = true;
                    tool.url = Some("http://127.0.0.1:11434".to_string());
                    if !ollama_models.is_empty() {
                        tool.version = Some(format!("{} models", ollama_models.len()));
                    }
                }
            }
            "lmstudio" => {
                if lmstudio_ok {
                    tool.installed = true;
                    tool.url = Some("http://127.0.0.1:1234".to_string());
                }
            }
            "comfyui" => {
                if comfy_ok {
                    tool.installed = true;
                    tool.url = Some("http://127.0.0.1:8188".to_string());
                }
            }
            "wireflow_mcp" => {
                if let Some(ref ep) = wf_endpoint {
                    tool.url = Some(ep.clone());
                }
                wf_installed = tool.installed || wf_configured;
                if wf_installed {
                    tool.installed = true;
                }
            }
            _ => {}
        }
    }

    let detected_tools: Vec<DetectedTool> = catalog.iter().filter(|t| t.installed).cloned().collect();
    let installed_tools_json: Vec<Value> = catalog
        .iter()
        .map(|t| {
            json!({
                "id": t.id,
                "name": t.name,
                "category": t.category,
                "installed": t.installed,
                "path": t.path,
                "version": t.version,
                "command": t.command,
                "url": t.url,
                "replaces_cloud": t.replaces_cloud,
            })
        })
        .collect();

    let mut perm = read_local_pc_permission(&app);
    perm.os = current_os();
    let ws_dir = state
        .workspace_dir
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|p| clean_display_path(p)))
        .or_else(|| {
            perm.workspace_dir
                .as_deref()
                .map(|s| clean_display_path(Path::new(s)))
        });
    perm.workspace_dir = ws_dir.clone();

    Ok(json!({
        "os": current_os(),
        "permission_granted": perm.granted,
        "full_access": perm.full_access,
        "permission": perm,
        "cli_model": true,                                       // F29: this app passes the level's model to a CLI
        "antigravity": { "installed": hands::antigravity_installed() },
        "ollama": {
            "connected": ollama_ok,
            "url": "http://127.0.0.1:11434",
            "models": ollama_models,
            "capabilities": Value::Object(ollama_caps),
        },
        "lmstudio": {
            "connected": lmstudio_ok,
            "url": "http://127.0.0.1:1234",
        },
        "comfyui": {
            "connected": comfy_ok,
            "url": "http://127.0.0.1:8188",
        },
        "wireflow_mcp": {
            "installed": wf_installed,
            "configured": wf_configured,
            "endpoint": wf_endpoint,
        },
        "tools": {
            "python": py_res.0,
            "node": node_res.0,
            "git": git_res.0,
            "ffmpeg": ffmpeg_res.0,
        },
        "detected_tools": detected_tools,
        "render": { "ready": find_local_browser().is_some() },
        "save_media": { "ready": true },                                      // T-50: fs.write takes «b64» (a picture or a voice made by the person's own account)
        "agent_browser": { "ready": cfg!(windows) && crate::hands::find_agent_browser().is_some() },
        "pc": { "ready": cfg!(windows) },                                     // F34: NEO's computer-use executor (pc.do)   // F17: the agents can drive the project's NEO Browser tab      // 17-dic: render.page can turn the folder's HTML/SVG into PNG or PDF
        "installed_tools": installed_tools_json,
        "workspace_dir": ws_dir,
    }))
}

fn spawn_external_browser(safe_url: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("cmd");
        cmd.raw_arg(format!("/C start \"\" \"{}\"", safe_url));
        cmd.creation_flags(0x08000000);
        cmd.spawn()
            .map_err(|e| format!("Failed to open browser: {}", e))?;
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(safe_url)
            .spawn()
            .map_err(|e| format!("Failed to open browser: {}", e))?;
        return Ok(());
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(safe_url)
            .spawn()
            .map_err(|e| format!("Failed to open browser: {}", e))?;
        return Ok(());
    }
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    let safe = validate_external_url(&url)?;
    spawn_external_browser(&safe)
}

fn emit_deep_link_to_window(app: &AppHandle, raw_url: &str) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.emit("neo:deep-link", raw_url.to_string());
    } else {
        let _ = app.emit("neo:deep-link", raw_url.to_string());
    }
}

// F28 (ola 0, 14-dic-2026): what comes back from the sign-in carries a one-time `code` (redeemed by the web with its verifier at
// POST /v1/auth/handoff/redeem), never the access or refresh token; the deep-link address built here carries only the code, the state,
// the NEO, `next` and an error. A session that arrived in a loopback POST body (`session_obj`) stays in the IPC payload, out of any address.
fn build_oauth_result_payload(
    scheme: &str,
    state_token: &str,
    code: Option<String>,
    vertical: Option<String>,
    next_p: Option<String>,
    err: Option<String>,
    session_obj: Option<Value>,
) -> (Value, String) {
    let deep_link_url = build_deep_link_callback_url(
        scheme,
        &[
            ("code", code.as_deref()),
            ("vertical", vertical.as_deref()),
            ("next", next_p.as_deref()),
            ("state", Some(state_token)),
            ("error", err.as_deref()),
        ],
    );
    let ok = err.is_none() && (code.is_some() || session_obj.is_some());
    let payload = json!({
        "ok": ok,
        "code": code,
        "vertical": vertical,
        "next": next_p,
        "state": state_token,
        "url": deep_link_url,
        "error": err,
        "session": session_obj,
    });
    (payload, deep_link_url)
}

/// F28: the web may bring its own state, the challenge of a verifier only it keeps (base64url(sha256), 43 characters).
fn valid_oauth_state(s: &str) -> bool {
    let n = s.len();
    (8..=128).contains(&n) && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// F28: a one-time code as the server mints it (secrets.token_urlsafe(32)): 32 to 64 base64url characters.
fn valid_handoff_code(s: &str) -> bool {
    let n = s.len();
    (32..=64).contains(&n) && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

fn read_http_request_bytes(stream: &mut std::net::TcpStream) -> Vec<u8> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;

    loop {
        if buf.len() >= 65536 {
            break;
        }
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse::<usize>().unwrap_or(0).min(65536);
                                }
                            }
                        }
                    }
                }
                if let Some(h_end) = header_end {
                    if buf.len() >= h_end + content_len {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    buf
}

pub fn is_oauth_callback_path(target: &str) -> bool {
    let path_only = target.split(['?', '#']).next().unwrap_or(target);
    let trimmed = path_only.trim_end_matches('/');
    trimmed == "/callback" || trimmed == "/auth/callback"
}

fn write_http_response(
    stream: &mut std::net::TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
    extra_headers: &str,
) {
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{}\r\n{}",
        status,
        content_type,
        body.as_bytes().len(),
        extra_headers,
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

#[tauri::command]
fn prepare_browser_oauth(
    app: AppHandle,
    state_mgr: State<'_, DesktopState>,
    scheme: Option<String>,
    state: Option<String>,
) -> Result<Value, String> {
    let scheme_norm = normalize_oauth_scheme(scheme);
    // F28: the web's challenge when it brings one (it keeps the verifier); otherwise a state of our own, as before
    let state_token = state
        .map(|s| s.trim().to_string())
        .filter(|s| valid_oauth_state(s))
        .unwrap_or_else(generate_oauth_state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed to bind OAuth loopback listener: {}", e))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let _ = listener.set_nonblocking(true);
    let callback_url = format!("http://127.0.0.1:{}/auth/callback", port);

    let entry = Arc::new(PendingOAuthEntry {
        scheme: scheme_norm.clone(),
        callback_url: callback_url.clone(),
        opened: AtomicBool::new(false),
        cancelled: AtomicBool::new(false),
        result: Mutex::new(None),
        notify: Arc::new(tokio::sync::Notify::new()),
    });

    if let Ok(mut pending) = state_mgr.oauth_pending.lock() {
        if pending.len() >= 8 {
            for old in pending.values() {
                old.cancelled.store(true, Ordering::SeqCst);
                old.notify.notify_waiters();
            }
            pending.clear();
        }
        pending.insert(state_token.clone(), Arc::clone(&entry));
    }
    if let Ok(mut latest) = state_mgr.latest_oauth_state.lock() {
        *latest = Some(state_token.clone());
    }

    let app_handle = app.clone();
    let expected_state = state_token.clone();
    let entry_bg = Arc::clone(&entry);
    let scheme_bg = scheme_norm.clone();

    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(300);
        let cors_hdrs = "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Allow-Private-Network: true\r\n";
        while std::time::Instant::now() < deadline {
            if entry_bg.cancelled.load(Ordering::SeqCst)
                || entry_bg.result.lock().map(|g| g.is_some()).unwrap_or(false)
            {
                break;
            }
            match listener.accept() {
                Ok((mut stream, _addr)) => {
                    let raw = read_http_request_bytes(&mut stream);
                    let split_pos = raw.windows(4).position(|w| w == b"\r\n\r\n");
                    let (hdr_bytes, body_bytes) = match split_pos {
                        Some(p) => (&raw[..p], &raw[p + 4..]),
                        None => (raw.as_slice(), &[][..]),
                    };
                    let hdr_str = String::from_utf8_lossy(hdr_bytes);
                    let first_line = hdr_str.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("/");
                    let path_only = target.split('?').next().unwrap_or("/");

                    if path_only == "/favicon.ico" {
                        write_http_response(&mut stream, "204 No Content", "text/plain", "", "");
                        continue;
                    }
                    if method.eq_ignore_ascii_case("OPTIONS") {
                        write_http_response(&mut stream, "204 No Content", "text/plain", "", cors_hdrs);
                        continue;
                    }
                    if !is_oauth_callback_path(path_only) {
                        write_http_response(&mut stream, "404 Not Found", "text/plain; charset=utf-8", "Not found", "");
                        continue;
                    }

                    if method.eq_ignore_ascii_case("GET") {
                        let q = parse_query_params(target);
                        let req_state = q
                            .get("state")
                            .or_else(|| q.get("app_state"))
                            .cloned()
                            .filter(|s| !s.is_empty());
                        if let Some(ref st) = req_state {
                            if st != &expected_state {
                                write_http_response(
                                    &mut stream,
                                    "400 Bad Request",
                                    "text/html; charset=utf-8",
                                    "<!doctype html><html><meta charset=utf-8><body><p>Estado de autenticación inválido / Invalid auth state.</p></body></html>",
                                    "",
                                );
                                continue;
                            }
                        }
                        // F28: only a one-time code is read; a token in this address (an older sign-in page) is ignored
                        let code = q.get("code").cloned().filter(|s| valid_handoff_code(s));
                        let vert = q.get("vertical").cloned().filter(|s| !s.is_empty());
                        let next_p = q.get("next").cloned().filter(|s| !s.is_empty());
                        let err = q.get("error").cloned().filter(|s| !s.is_empty());

                        let (payload, deep_link_url) = build_oauth_result_payload(
                            &scheme_bg,
                            &expected_state,
                            code,
                            vert,
                            next_p,
                            err.clone(),
                            None,
                        );
                        let html = if err.is_some() {
                            "<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\"><title>NEO</title><style>body{font-family:system-ui,sans-serif;background:#0d0c0b;color:#f4f7f6;display:grid;place-items:center;min-height:100vh;margin:0;padding:24px;text-align:center}.card{max-width:440px;padding:28px;border-radius:16px;border:1px solid rgba(255,255,255,.14);background:#161514}</style></head><body><div class=\"card\"><h2>No se pudo completar el acceso</h2><p>Vuelve a la app de NEO e inténtalo de nuevo. · Could not complete sign-in. Return to the NEO app and try again.</p></div></body></html>"
                        } else {
                            "<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\"><title>NEO</title><style>body{font-family:system-ui,sans-serif;background:#0d0c0b;color:#f4f7f6;display:grid;place-items:center;min-height:100vh;margin:0;padding:24px;text-align:center}.card{max-width:440px;padding:28px;border-radius:16px;border:1px solid rgba(224,115,42,.38);background:#161514}h2{color:#e0732a;margin:0 0 10px}</style></head><body><div class=\"card\"><h2>Listo, sesión iniciada en NEO. Puedes cerrar esta pestaña.</h2><p>Done, signed in to NEO. You can close this tab.</p></div><script>setTimeout(function(){try{window.close()}catch(e){}},450);</script></body></html>"
                        };
                        write_http_response(&mut stream, "200 OK", "text/html; charset=utf-8", html, "");
                        emit_deep_link_to_window(&app_handle, &deep_link_url);
                        show_main_window(&app_handle);
                        if let Ok(mut res) = entry_bg.result.lock() {
                            *res = Some(payload);
                        }
                        entry_bg.notify.notify_waiters();
                        break;
                    }

                    if method.eq_ignore_ascii_case("POST") {
                        let body_val: Value = serde_json::from_slice(body_bytes).unwrap_or_else(|_| json!({}));
                        let req_state = body_val
                            .get("app_state")
                            .or_else(|| body_val.get("state"))
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        if let Some(st) = req_state {
                            if st != expected_state {
                                write_http_response(&mut stream, "400 Bad Request", "application/json", "{\"ok\":false,\"error\":\"invalid_state\"}", cors_hdrs);
                                continue;
                            }
                        }
                        let code = body_val
                            .get("code")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| valid_handoff_code(s))
                            .map(str::to_string);
                        let vert = body_val
                            .get("vertical")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        let next_p = body_val
                            .get("next")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        let err = body_val
                            .get("error")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        let session_obj = body_val.get("session").cloned().filter(|v| v.is_object());
                        let (payload, deep_link_url) = build_oauth_result_payload(
                            &scheme_bg,
                            &expected_state,
                            code,
                            vert,
                            next_p,
                            err,
                            session_obj,
                        );
                        write_http_response(&mut stream, "200 OK", "application/json", "{\"ok\":true}", cors_hdrs);
                        emit_deep_link_to_window(&app_handle, &deep_link_url);
                        show_main_window(&app_handle);
                        if let Ok(mut res) = entry_bg.result.lock() {
                            *res = Some(payload);
                        }
                        entry_bg.notify.notify_waiters();
                        break;
                    }

                    write_http_response(&mut stream, "405 Method Not Allowed", "text/plain", "Method Not Allowed", "");
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(35));
                }
                Err(_) => break,
            }
        }
    });

    Ok(json!({
        "callback_url": callback_url,
        "state": state_token,
        "scheme": scheme_norm,
    }))
}

#[tauri::command]
async fn complete_browser_oauth(
    app: AppHandle,
    state_mgr: State<'_, DesktopState>,
    state: Option<String>,
    auth_url: Option<String>,
) -> Result<Value, String> {
    let state_key = state
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| state_mgr.latest_oauth_state.lock().ok().and_then(|g| g.clone()))
        .ok_or_else(|| "No pending OAuth state".to_string())?;

    let entry = state_mgr
        .oauth_pending
        .lock()
        .map_err(|e| e.to_string())?
        .get(&state_key)
        .cloned()
        .ok_or_else(|| "No pending OAuth session found for state".to_string())?;

    if let Some(raw_url) = auth_url.map(|u| u.trim().to_string()).filter(|u| !u.is_empty()) {
        if !entry.opened.swap(true, Ordering::SeqCst) {
            let safe = validate_external_url(&raw_url)?;
            spawn_external_browser(&safe)?;
        }
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
    loop {
        let notified = entry.notify.notified();
        if let Some(res) = entry.result.lock().ok().and_then(|g| g.clone()) {
            if let Ok(mut map) = state_mgr.oauth_pending.lock() {
                map.remove(&state_key);
            }
            show_main_window(&app);
            return Ok(res);
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            entry.cancelled.store(true, Ordering::SeqCst);
            if let Ok(mut map) = state_mgr.oauth_pending.lock() {
                map.remove(&state_key);
            }
            return Err("Browser sign-in timed out before callback arrived".to_string());
        }
        let _ = tokio::time::timeout(deadline - now, notified).await;
    }
}

fn resolve_pending_oauth_from_deep_link(app: &AppHandle, raw_url: &str) {
    let low = raw_url.trim().to_ascii_lowercase();
    let scheme = if low.starts_with("neobrowser://auth/callback") {
        "neobrowser"
    } else if low.starts_with("neo://auth/callback") {
        "neo"
    } else {
        return;
    };
    let q = parse_query_params(raw_url);
    let code = q.get("code").cloned().filter(|s| valid_handoff_code(s));   // F28: a code, never a token
    let err = q.get("error").cloned().filter(|s| !s.is_empty());
    if code.is_none() && err.is_none() {
        return;
    }
    let vert = q.get("vertical").cloned().filter(|s| !s.is_empty());
    let next_p = q.get("next").cloned().filter(|s| !s.is_empty());
    let req_state = q
        .get("state")
        .or_else(|| q.get("app_state"))
        .cloned()
        .filter(|s| !s.is_empty());
    let state_mgr = app.state::<DesktopState>();
    let target_key = req_state.or_else(|| state_mgr.latest_oauth_state.lock().ok().and_then(|g| g.clone()));
    if let Some(key) = target_key {
        let entry_opt = state_mgr.oauth_pending.lock().ok().and_then(|m| m.get(&key).cloned());
        if let Some(entry) = entry_opt {
            let (payload, _) = build_oauth_result_payload(scheme, &key, code, vert, next_p, err, None);
            if let Ok(mut res) = entry.result.lock() {
                *res = Some(payload);
            }
            entry.notify.notify_waiters();
        }
    }
}

fn handle_deep_link_args(app: &AppHandle, args: &[String]) {
    for raw_url in extract_deep_link_urls(args) {
        emit_deep_link_to_window(app, &raw_url);
        resolve_pending_oauth_from_deep_link(app, &raw_url);
    }
}

const OLLAMA_MIN_CTX: usize = 16_384;
const OLLAMA_MAX_CTX: usize = 65_536;

/// How much text Ollama must keep in view for this turn. Without `num_ctx` it keeps 4,096 tokens and silently drops the rest of the
/// prompt, so the model answers without having read the request. Fixed steps (16k, 32k, 64k): a different size reloads the model.
fn ollama_num_ctx(system: &str, prompt: &str, max_tokens: u32) -> Result<usize, String> {
    let chars = system.chars().count() + prompt.chars().count();
    let input = chars * 2 / 5 + 256; // 2.5 characters a token: on the safe side for Spanish, English and code
    if input + 1024 > OLLAMA_MAX_CTX {
        return Err("This request is too long for the local model".to_string());
    }
    let need = input + max_tokens as usize;
    let mut ctx = OLLAMA_MIN_CTX;
    while ctx < need && ctx < OLLAMA_MAX_CTX {
        ctx *= 2;
    }
    Ok(ctx)
}

/// F34 · the computer-use turn the server built for this computer's Ollama: only 127.0.0.1:11434, only /api/chat, never streamed.
/// Returns the model's message (its tool calls and text); the server reads it as that turn.
#[tauri::command]
async fn ollama_cu_turn(body: Value) -> Result<Value, String> {
    let mut body = body;
    if !body.is_object() || body.get("model").and_then(|m| m.as_str()).unwrap_or("").is_empty() {
        return Err("the turn has no model".into());
    }
    body["stream"] = json!(false);
    ACTIVE_LOCAL_TASKS.fetch_add(1, Ordering::SeqCst);
    let res = async {
        let client = reqwest::Client::builder().timeout(Duration::from_secs(300)).build().map_err(|e| e.to_string())?;
        let resp = client
            .post("http://127.0.0.1:11434/api/chat")
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("Ollama connection error: {}", e))?;
        let status = resp.status();
        let out: Value = resp.json().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("Ollama HTTP {}: {}", status, out.get("error").cloned().unwrap_or(Value::Null)));
        }
        Ok(out.get("message").cloned().unwrap_or_else(|| json!({})))
    }
    .await;
    ACTIVE_LOCAL_TASKS.fetch_sub(1, Ordering::SeqCst);
    res
}

#[tauri::command]
async fn execute_local_model_step(req: LocalStepRequest) -> Result<Value, String> {
    ACTIVE_LOCAL_TASKS.fetch_add(1, Ordering::SeqCst);
    let res = execute_local_model_step_inner(req).await;
    ACTIVE_LOCAL_TASKS.fetch_sub(1, Ordering::SeqCst);
    res
}

/// T-46 · what the provider says this call used, for the person's own cap: tokens and, when it gives it, the real cost in dollars.
/// Never the key nor the text. Null when the answer carries no usage.
fn own_usage(body: &Value) -> Value {
    let Some(u) = body.get("usage").filter(|u| u.is_object()) else {
        return Value::Null;
    };
    let n = |ks: &[&str]| ks.iter().find_map(|k| u.pointer(k).and_then(|v| v.as_u64()));
    let input = n(&["/input_tokens", "/prompt_tokens"]);
    let mut output = n(&["/output_tokens", "/completion_tokens"]);
    // some providers leave the thinking out of the completion and only show it in the total
    if let (Some(i), Some(o), Some(t)) = (input, output, n(&["/total_tokens"])) {
        output = Some(o.max(t.saturating_sub(i)));
    }
    json!({
        "input_tokens": input,
        "output_tokens": output,
        "cached_tokens": n(&["/input_tokens_details/cached_tokens", "/prompt_tokens_details/cached_tokens"]),
        "cost_usd": u.get("cost").and_then(|v| v.as_f64()),
    })
}

async fn execute_local_model_step_inner(req: LocalStepRequest) -> Result<Value, String> {
    let pid = req.provider.trim().to_lowercase();
    // bloque 11: a signed-in local CLI used as the model (its own session on this computer; no key leaves it)
    if let Some(bridge) = pid.strip_prefix("cli:") {
        let text = hands::cli_as_model_run(bridge, &req.model, &req.system, &req.prompt, None, None).await?;
        return Ok(json!({ "ok": true, "text": text, "provider": format!("cli:{}", bridge), "model": bridge }));
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| e.to_string())?;

    let max_tok = req.max_tokens.unwrap_or(2048);

    if pid == "ollama" {
        let model = if req.model.trim().is_empty() {
            "llama3.2".to_string()
        } else {
            req.model.trim().to_string()
        };
        let num_ctx = ollama_num_ctx(&req.system, &req.prompt, max_tok)?;
        // F14: the pictures go in the message; a model that cannot see refuses them, and the turn is asked again without them
        let mut images_sent = !req.images.is_empty();
        let ask = |with_images: bool| {
            let mut user = json!({ "role": "user", "content": req.prompt });
            if with_images {
                user["images"] = json!(req.images);
            }
            client
                .post("http://127.0.0.1:11434/api/chat")
                .json(&json!({
                    "model": model,
                    "stream": false,
                    "options": { "num_ctx": num_ctx },
                    "messages": [
                        { "role": "system", "content": req.system },
                        user
                    ]
                }))
                .send()
        };
        let mut resp = ask(images_sent).await.map_err(|e| format!("Ollama connection error: {}", e))?;
        if images_sent && !resp.status().is_success() {
            images_sent = false;
            resp = ask(false).await.map_err(|e| format!("Ollama connection error: {}", e))?;
        }
        let status = resp.status();
        let body: Value = resp.json().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("Ollama HTTP {}: {}", status, body));
        }
        let text = body
            .pointer("/message/content")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        return Ok(json!({
            "ok": true,
            "text": text,
            "provider": "ollama",
            "model": model,
            "images_sent": images_sent,
        }));
    }

    if pid == "claude_api" {
        let key = read_keyring("claude_api")
            .ok_or_else(|| "No Anthropic API key found in OS keyring".to_string())?;
        let model = if req.model.trim().is_empty() {
            "claude-opus-5-5".to_string()
        } else {
            req.model.trim().to_string()
        };
        let resp = client
            .post("https://api.anthropic.com/v1/messages")
            .header("x-api-key", key)
            .header("anthropic-version", "2023-06-01")
            .json(&json!({
                "model": model,
                "max_tokens": max_tok,
                "system": req.system,
                "messages": [{ "role": "user", "content": req.prompt }]
            }))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status();
        let body: Value = resp.json().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("Anthropic HTTP {}: {}", status, body));
        }
        let mut out = String::new();
        if let Some(arr) = body.get("content").and_then(|c| c.as_array()) {
            for block in arr {
                if let Some(t) = block.get("text").and_then(|t| t.as_str()) {
                    out.push_str(t);
                }
            }
        }
        return Ok(json!({
            "ok": true,
            "text": out.trim(),
            "provider": "claude_api",
            "model": model,
            "usage": own_usage(&body),
        }));
    }

    // T19 · Single unified ChatGPT / Codex / OpenAI adapter calling `/v1/responses` without temperature, top_p, or max_tokens,
    // with automatic downward model fallback (T04) across `req.candidates` (`gpt-6.2-astra` -> `gpt-6.2-sol` -> `gpt-6-luna` -> `gpt-6.1-terra`).
    if pid == "chatgpt_oauth" || pid == "openai" || pid == "codex" || pid == "openai_api" {
        let own_key = if pid == "openai_api" { read_keyring("openai_api") } else { None };
        let session = own_key.is_none(); // the ChatGPT session answers: it is not spending of a key
        let key = if pid == "openai_api" {
            own_key.or_else(|| read_keyring("chatgpt_oauth"))
        } else {
            read_keyring("chatgpt_oauth").or_else(|| read_keyring(&pid))
        }
        .ok_or_else(|| "No ChatGPT / OpenAI token or API key configured in OS keyring".to_string())?;
        let client_id = std::env::var("NEO_OPENAI_CLIENT_ID")
            .or_else(|_| std::env::var("OPENAI_CODEX_CLIENT_ID"))
            .unwrap_or_else(|_| DEFAULT_OPENAI_CLIENT_ID.to_string());
        let primary = if req.model.trim().is_empty() {
            "gpt-6.2-sol".to_string()
        } else {
            req.model.trim().to_string()
        };
        let mut try_models: Vec<String> = req.candidates.clone().unwrap_or_default();
        if !try_models.contains(&primary) {
            try_models.insert(0, primary.clone());
        }
        for fallback_m in ["gpt-6.2-sol", "gpt-6-luna", "gpt-6.1-terra"] {
            let s = fallback_m.to_string();
            if !try_models.contains(&s) {
                try_models.push(s);
            }
        }
        let effort = req.reasoning_effort.clone().unwrap_or_else(|| "low".to_string());
        let mut last_err = String::new();
        for m_try in try_models {
            let mut payload = json!({
                "model": m_try,
                "instructions": req.system,
                "input": req.prompt,
            });
            if matches!(effort.as_str(), "low" | "medium" | "high") {
                if let Some(obj) = payload.as_object_mut() {
                    obj.insert("reasoning".to_string(), json!({ "effort": effort }));
                }
            }
            let resp = client
                .post("https://api.openai.com/v1/responses")
                .bearer_auth(&key)
                .header("x-openai-client-id", &client_id)
                .json(&payload)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let status = resp.status();
            let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if status.is_success() {
                let mut out_text = body
                    .get("output_text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if out_text.is_empty() {
                    if let Some(arr) = body.get("output").and_then(|v| v.as_array()) {
                        let mut parts: Vec<String> = Vec::new();
                        for item in arr {
                            if let Some(carr) = item.get("content").and_then(|c| c.as_array()) {
                                for c in carr {
                                    if let Some(t) = c.get("text").and_then(|t| t.as_str()) {
                                        parts.push(t.to_string());
                                    }
                                }
                            }
                        }
                        out_text = parts.join("\n").trim().to_string();
                    }
                }
                return Ok(json!({
                    "ok": true,
                    "text": out_text,
                    "provider": pid,
                    "model": m_try,
                    "fallback_applied": m_try != primary,
                    "usage": own_usage(&body),
                    "session": session,
                }));
            }
            last_err = format!("OpenAI /v1/responses HTTP {} for {}: {}", status, m_try, body);
            if status.as_u16() != 403 && status.as_u16() != 404 {
                break;
            }
        }
        // Fallback to /chat/completions for standard OpenAI API keys when /responses rejects the model
        if pid == "openai_api" {
            let chat_resp = client
                .post("https://api.openai.com/v1/chat/completions")
                .bearer_auth(&key)
                .json(&json!({
                    "model": primary,
                    "messages": [
                        { "role": "system", "content": req.system },
                        { "role": "user", "content": req.prompt }
                    ]
                }))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if chat_resp.status().is_success() {
                let chat_body: Value = chat_resp.json().await.unwrap_or_else(|_| json!({}));
                let text = chat_body
                    .pointer("/choices/0/message/content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                return Ok(json!({
                    "ok": true,
                    "text": text,
                    "provider": pid,
                    "model": primary,
                    "fallback_applied": false,
                    "usage": own_usage(&chat_body),
                    "session": session,
                }));
            }
        }
        return Err(last_err);
    }

    // OpenAI-compatible BYOK endpoints (Gemini AI Studio, Grok xAI, GLM/MiniMax/Kimi, GitHub Copilot, OpenRouter, LM Studio)
    let (base_url, default_model, key_opt) = match pid.as_str() {
        "gemini_ai_studio" => (
            "https://generativelanguage.googleapis.com/v1beta/openai",
            "gemini-4-argon",
            read_keyring("gemini_ai_studio"),
        ),
        "grok_xai" => (
            "https://api.x.ai/v1",
            "grok-3-mini",
            read_keyring("grok_xai"),
        ),
        "github_copilot" => (
            "https://models.inference.ai.azure.com",
            "gpt-4o",
            read_keyring("github_copilot"),
        ),
        "openrouter" => (
            "https://openrouter.ai/api/v1",
            "openai/gpt-4o-mini",
            read_keyring("openrouter"),
        ),
        "glm_minimax_kimi" => {
            if let Some(k) = read_keyring("glm_minimax_kimi:minimax") {
                ("https://api.minimax.chat/v1", "MiniMax-Text-01", Some(k))
            } else if let Some(k) = read_keyring("glm_minimax_kimi:kimi") {
                ("https://api.moonshot.cn/v1", "moonshot-v1-8k", Some(k))
            } else {
                (
                    "https://open.bigmodel.cn/api/paas/v4",
                    "glm-4.5",
                    read_keyring("glm_minimax_kimi:zai").or_else(|| read_keyring("glm_minimax_kimi")),
                )
            }
        }
        "lmstudio" => ("http://127.0.0.1:1234/v1", "local-model", Some("lm-studio".to_string())),
        _ => (
            "https://api.openai.com/v1",
            "gpt-4.1",
            read_keyring("chatgpt_oauth").or_else(|| read_keyring(&pid)),
        ),
    };

    let key = key_opt.ok_or_else(|| format!("No API key configured in OS keyring for {}", pid))?;
    let model = if req.model.trim().is_empty() {
        default_model.to_string()
    } else {
        req.model.trim().to_string()
    };

    let resp = client
        .post(format!("{}/chat/completions", base_url.trim_end_matches('/')))
        .bearer_auth(key)
        .json(&json!({
            "model": model,
            "messages": [
                { "role": "system", "content": req.system },
                { "role": "user", "content": req.prompt }
            ]
        }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    let body: Value = resp.json().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("Provider {} HTTP {}: {}", pid, status, body));
    }
    let text = body
        .pointer("/choices/0/message/content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    Ok(json!({
        "ok": true,
        "text": text,
        "provider": pid,
        "model": model,
        "usage": own_usage(&body),
    }))
}

#[tauri::command]
async fn pick_project_folder(
    app: AppHandle,
    state: State<'_, DesktopState>,
    initial_path: Option<String>,
) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt;
    let mut builder = app.dialog().file();
    let fallback_init = initial_path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| read_local_pc_permission(&app).workspace_dir)
        .or_else(default_picker_home_dir);
    let chosen_dir = fallback_init
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| default_picker_home_dir().map(PathBuf::from).filter(|p| p.is_dir()));
    if let Some(p) = chosen_dir {
        builder = builder.set_directory(p);
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    builder.pick_folder(move |picked| {
        let _ = tx.send(picked);
    });
    let picked = rx
        .await
        .map_err(|_| "Folder picker closed unexpectedly".to_string())?;
    if let Some(fp) = picked {
        let path = fp
            .into_path()
            .map_err(|e| format!("Could not resolve selected folder path: {}", e))?;
        if !path.exists() {
            fs::create_dir_all(&path).map_err(|e| {
                format!(
                    "Could not create selected project folder ({}): {}",
                    path.display(),
                    e
                )
            })?;
        }
        let canon = path.canonicalize().unwrap_or(path);
        if !canon.is_dir() {
            return Err(format!(
                "Selected path is not an accessible directory: {}",
                clean_display_path(&canon)
            ));
        }
        let s = clean_display_path(&canon);
        if let Ok(mut guard) = state.workspace_dir.lock() {
            *guard = Some(canon);
        } else {
            return Err("Desktop workspace state lock failed".to_string());
        }
        let perm_path = permission_file_path_checked(&app)?;
        write_workspace_dir_at(&perm_path, Some(s.clone()))?;
        return Ok(Some(s));
    }
    Ok(None)
}

pub fn classify_file_category(ext: &str) -> &'static str {
    match ext.trim().trim_start_matches('.').to_ascii_lowercase().as_str() {
        "rs" | "py" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "json" | "yaml" | "yml"
        | "toml" | "html" | "htm" | "css" | "scss" | "sql" | "sh" | "ps1" | "bat" | "go"
        | "java" | "kt" | "swift" | "c" | "cpp" | "h" | "hpp" | "cs" | "rb" | "php" | "vue"
        | "svelte" | "astro" | "xml" | "ini" | "cfg" | "lock" => "code",
        "mp4" | "mov" | "mkv" | "webm" | "avi" | "m4v" | "flv" | "wmv" | "prproj" | "capcut"
        | "drp" => "video",
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "tiff" | "tif" | "ico" | "heic"
        | "avif" | "raw" => "image",
        "mp3" | "wav" | "m4a" | "ogg" | "flac" | "aac" | "wma" | "aiff" | "opus" | "mid"
        | "midi" => "audio",
        "md" | "txt" | "pdf" | "doc" | "docx" | "ppt" | "pptx" | "xls" | "xlsx" | "csv"
        | "rtf" | "odt" | "ods" | "odp" | "tex" | "epub" => "doc",
        "svg" | "fig" | "sketch" | "psd" | "ai" | "xd" | "blend" | "fbx" | "obj" | "glb"
        | "gltf" | "stl" | "3ds" | "dae" | "eps" | "indd" | "afdesign" | "afphoto" => "design",
        _ => "other",
    }
}

pub fn scan_workspace_dir_inner(
    root: &Path,
    max_entries: Option<usize>,
    max_depth: Option<usize>,
    query: Option<&str>,
) -> Result<Value, String> {
    if !root.is_dir() {
        return Err("Authorized workspace folder does not exist".to_string());
    }
    let canon_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let display_root = clean_display_path(&canon_root);
    let cap = max_entries.unwrap_or(200).min(500);
    let depth_cap = max_depth.unwrap_or(4).min(6);
    let q_norm = query
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut files: Vec<Value> = Vec::new();
    let mut truncated = false;
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(canon_root.clone(), String::new(), 0)];

    while let Some((dir_path, rel_prefix, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir_path) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name().to_string_lossy().to_ascii_lowercase());
        let mut subdirs: Vec<(PathBuf, String, usize)> = Vec::new();

        for entry in entries {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let name_low = name.to_ascii_lowercase();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let entry_path = entry.path();
            let rel_path = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{}/{}", rel_prefix, name)
            };

            if ft.is_dir() {
                if matches!(
                    name_low.as_str(),
                    "node_modules" | "target" | ".venv" | "dist" | "build" | "__pycache__"
                ) {
                    continue;
                }
                if depth < depth_cap {
                    subdirs.push((entry_path, rel_path, depth + 1));
                }
            } else if ft.is_file() {
                let ext = entry_path
                    .extension()
                    .map(|e| e.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                let category = classify_file_category(&ext);
                if let Some(ref q) = q_norm {
                    if !rel_path.to_ascii_lowercase().contains(q) && !category.contains(q.as_str()) {
                        continue;
                    }
                }
                if files.len() >= cap {
                    truncated = true;
                    break;
                }
                let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                files.push(json!({
                    "rel_path": rel_path,
                    "name": name,
                    "ext": ext,
                    "size_bytes": size_bytes,
                    "category": category,
                }));
            }
        }
        if truncated {
            break;
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    Ok(json!({
        "ok": true,
        "workspace_dir": display_root,
        "os": current_os(),
        "total_files": files.len(),
        "truncated": truncated,
        "files": files,
    }))
}

#[tauri::command]
fn scan_workspace_files(
    app: AppHandle,
    state: State<'_, DesktopState>,
    max_entries: Option<usize>,
    max_depth: Option<usize>,
    query: Option<String>,
) -> Result<Value, String> {
    let root = state
        .workspace_dir
        .lock()
        .map_err(|e| e.to_string())?
        .clone()
        .or_else(|| {
            read_local_pc_permission(&app)
                .workspace_dir
                .map(PathBuf::from)
                .filter(|p| p.is_dir())
        })
        .ok_or_else(|| "No local project folder has been authorized yet".to_string())?;
    scan_workspace_dir_inner(&root, max_entries, max_depth, query.as_deref())
}

fn resolve_scoped_path(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err("Absolute paths are not allowed".to_string());
    }
    for comp in rel_path.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("Path traversal outside the workspace folder is forbidden".to_string());
            }
            Component::Normal(os_str) => {
                let s = os_str.to_string_lossy();
                if s.starts_with('.') {
                    return Err("Hidden dotfiles cannot be accessed".to_string());
                }
            }
            Component::CurDir => {}
        }
    }
    let joined = root.join(rel_path);
    if joined.exists() {
        let canon_root = root.canonicalize().map_err(|e| e.to_string())?;
        let canon_target = joined.canonicalize().map_err(|e| e.to_string())?;
        if !canon_target.starts_with(&canon_root) {
            return Err("Symlink escape outside workspace is forbidden".to_string());
        }
    }
    Ok(joined)
}

#[tauri::command]
fn workspace_file_op(
    app: AppHandle,
    state: State<'_, DesktopState>,
    req: WorkspaceFileOpRequest,
) -> Result<Value, String> {
    let root = state
        .workspace_dir
        .lock()
        .map_err(|e| e.to_string())?
        .clone()
        .or_else(|| {
            read_local_pc_permission(&app)
                .workspace_dir
                .map(PathBuf::from)
                .filter(|p| p.is_dir())
        })
        .ok_or_else(|| "No local project folder has been authorized yet".to_string())?;

    let rel = req.rel_path.unwrap_or_default();
    match req.op.as_str() {
        "list" => {
            let target = if rel.trim().is_empty() {
                root.clone()
            } else {
                resolve_scoped_path(&root, &rel)?
            };
            let mut entries = Vec::new();
            for entry in fs::read_dir(target).map_err(|e| e.to_string())? {
                let entry = entry.map_err(|e| e.to_string())?;
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    continue;
                }
                let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
                entries.push(json!({ "name": name, "is_dir": is_dir }));
            }
            Ok(json!({ "entries": entries }))
        }
        "read" => {
            let target = resolve_scoped_path(&root, &rel)?;
            let content = fs::read_to_string(target).map_err(|e| e.to_string())?;
            Ok(json!({ "content": content }))
        }
        "write" => {
            let target = resolve_scoped_path(&root, &rel)?;
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&target, req.content.unwrap_or_default()).map_err(|e| e.to_string())?;
            Ok(json!({ "written": true }))
        }
        _ => Err(format!("Unsupported workspace operation: {}", req.op)),
    }
}

// -- Ola 7: Local hub (Official ACP/CLI bridges, Custom MCPs, GitHub Repos, Local Skills) --

#[allow(dead_code)]
struct OfficialCliSpec {
    id: &'static str,
    name: &'static str,
    channel: &'static str,
    bins: &'static [&'static str],
    win_localappdata: &'static [&'static str],
    win_appdata: &'static [&'static str],
    win_userprofile: &'static [&'static str],
    macos_paths: &'static [&'static str],
    linux_paths: &'static [&'static str],
}

const OFFICIAL_CLI_SPECS: &[OfficialCliSpec] = &[
    OfficialCliSpec {
        id: "claude",
        name: "Claude Code CLI",
        channel: "cli",
        bins: &["claude"],
        win_localappdata: &[
            r"Programs\claude\claude.exe",
            // Block 4 (9-dic-2026): %LOCALAPPDATA%\AnthropicClaude\claude.exe is the Claude Desktop app, not Claude Code: never listed here.
            r"pnpm\claude.cmd",
            r"pnpm\claude.exe",
        ],
        win_appdata: &[r"npm\claude.cmd", r"npm\claude"],
        win_userprofile: &[
            r".local\bin\claude.exe",
            r".claude\local\claude.exe",
            r"scoop\shims\claude.cmd",
            r"scoop\shims\claude.exe",
            r".bun\bin\claude.exe",
        ],
        macos_paths: &["/opt/homebrew/bin/claude", "/usr/local/bin/claude"],
        linux_paths: &["/usr/local/bin/claude", "/usr/bin/claude"],
    },
    OfficialCliSpec {
        id: "codex",
        name: "OpenAI Codex CLI",
        channel: "cli",
        bins: &["codex"],
        win_localappdata: &[r"Programs\codex\codex.exe", r"pnpm\codex.cmd", r"pnpm\codex.exe"],
        win_appdata: &[r"npm\codex.cmd", r"npm\codex"],
        win_userprofile: &[
            r".local\bin\codex.exe",
            r".cargo\bin\codex.exe",
            r"scoop\shims\codex.cmd",
            r"scoop\shims\codex.exe",
            r".bun\bin\codex.exe",
        ],
        macos_paths: &["/opt/homebrew/bin/codex", "/usr/local/bin/codex"],
        linux_paths: &["/usr/local/bin/codex", "/usr/bin/codex"],
    },
    OfficialCliSpec {
        id: "gemini",
        name: "Gemini CLI",
        channel: "cli",
        bins: &["gemini"],
        win_localappdata: &[r"Programs\gemini\gemini.exe", r"pnpm\gemini.cmd", r"pnpm\gemini.exe"],
        win_appdata: &[r"npm\gemini.cmd", r"npm\gemini"],
        win_userprofile: &[
            r".local\bin\gemini.exe",
            r"scoop\shims\gemini.cmd",
            r"scoop\shims\gemini.exe",
            r".bun\bin\gemini.exe",
        ],
        macos_paths: &["/opt/homebrew/bin/gemini", "/usr/local/bin/gemini"],
        linux_paths: &["/usr/local/bin/gemini", "/usr/bin/gemini"],
    },
    // 10.9.6 (owner, 18-dic) · Antigravity's own command line, «agy»: it reads the request on standard input and works in the folder
    // with the person's Google session. The Antigravity app itself (Antigravity.exe) is only «open the folder in».
    OfficialCliSpec {
        id: "antigravity",
        name: "Antigravity CLI",
        channel: "cli",
        bins: &["agy"],
        win_localappdata: &[r"agy\bin\agy.exe"],
        win_appdata: &[],
        win_userprofile: &[r".local\bin\agy.exe"],
        macos_paths: &["/opt/homebrew/bin/agy", "/usr/local/bin/agy"],
        linux_paths: &["/usr/local/bin/agy", "/usr/bin/agy"],
    },
];

fn build_tokio_process_command(bin: &Path, args: &[String]) -> tokio::process::Command {
    #[cfg(windows)]
    let use_cmd_wrapper = bin
        .extension()
        .and_then(|e| e.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"))
        .unwrap_or(false);
    #[cfg(not(windows))]
    let use_cmd_wrapper = false;

    let mut cmd = if use_cmd_wrapper {
        let mut c = tokio::process::Command::new("cmd");
        c.arg("/C").arg(bin);
        c.args(args);
        c
    } else {
        let mut c = tokio::process::Command::new(bin);
        c.args(args);
        c
    };
    #[cfg(windows)]
    {
        cmd.creation_flags(0x08000000);
    }
    cmd
}

fn build_tokio_shell_or_bin_command(raw_cmd: &str, args: &[String]) -> tokio::process::Command {
    let resolved = find_in_path(&[raw_cmd]);
    if let Some(ref bin) = resolved {
        return build_tokio_process_command(bin, args);
    }
    #[cfg(windows)]
    let looks_cmd = raw_cmd.to_ascii_lowercase().ends_with(".cmd")
        || raw_cmd.to_ascii_lowercase().ends_with(".bat");
    #[cfg(not(windows))]
    let looks_cmd = false;

    let mut cmd = if looks_cmd {
        let mut c = tokio::process::Command::new("cmd");
        c.arg("/C").arg(raw_cmd);
        c.args(args);
        c
    } else {
        let mut c = tokio::process::Command::new(raw_cmd);
        c.args(args);
        c
    };
    #[cfg(windows)]
    {
        cmd.creation_flags(0x08000000);
    }
    cmd
}

/// Block 4 (9-dic-2026): the Claude Desktop app ships a `claude.exe` too (Windows: %LOCALAPPDATA%\AnthropicClaude, macOS: Claude.app).
/// It is not Claude Code's CLI and must never be detected as it.
pub fn is_claude_desktop_app(path: &std::path::Path) -> bool {
    let s = path.to_string_lossy().to_lowercase().replace('\\', "/");
    s.contains("/anthropicclaude/") || s.contains("/claude.app/")
}

fn find_official_cli_binary(spec: &OfficialCliSpec) -> Option<PathBuf> {
    let hit = find_official_cli_binary_raw(spec)?;
    if spec.id == "claude" && is_claude_desktop_app(&hit) {
        return None;
    }
    Some(hit)
}

/// v10.9.0: the CLI that Claude Desktop and Codex Desktop bring inside, newest version first. The search is bounded (known folders,
/// at most 64 entries per level) and reads names only.
///   Windows: %LOCALAPPDATA%\Claude-Data\claude_*\claude-code\<ver>\<hash>\claude.exe · %LOCALAPPDATA%\OpenAI\Codex\bin\<hash>\codex.exe
///   macOS:   ~/Library/Application Support/Claude-Data/claude_*/claude-code/<ver>/<hash>/claude · /Applications/Codex.app/Contents/Resources/codex
pub fn find_bundled_cli(id: &str) -> Option<PathBuf> {
    fn subdirs(p: &Path) -> Vec<PathBuf> {
        fs::read_dir(p).ok().map(|it| it.flatten().take(64).map(|e| e.path()).filter(|x| x.is_dir()).collect()).unwrap_or_default()
    }
    fn newest(c: Vec<PathBuf>) -> Option<PathBuf> {
        c.into_iter()
            .filter(|p| p.is_file())
            .max_by_key(|p| fs::metadata(p).and_then(|m| m.modified()).ok())
    }
    let mut cands: Vec<PathBuf> = Vec::new();
    #[cfg(windows)]
    {
        let Some(lad) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) else { return None };
        match id {
            "claude" => {
                for inst in subdirs(&lad.join("Claude-Data")) {
                    if !inst.file_name().map(|n| n.to_string_lossy().starts_with("claude_")).unwrap_or(false) { continue; }
                    for ver in subdirs(&inst.join("claude-code")) {
                        for h in subdirs(&ver) { cands.push(h.join("claude.exe")); }
                    }
                }
            }
            "codex" => {
                for h in subdirs(&lad.join("OpenAI").join("Codex").join("bin")) { cands.push(h.join("codex.exe")); }
            }
            _ => {}
        }
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
        match id {
            "claude" => {
                for inst in subdirs(&home.join("Library/Application Support/Claude-Data")) {
                    for ver in subdirs(&inst.join("claude-code")) {
                        for h in subdirs(&ver) { cands.push(h.join("claude")); }
                    }
                }
            }
            "codex" => {
                cands.push(PathBuf::from("/Applications/Codex.app/Contents/Resources/codex"));
                cands.push(home.join("Applications/Codex.app/Contents/Resources/codex"));
            }
            _ => {}
        }
    }
    let _ = id;
    newest(cands)
}

fn find_official_cli_binary_raw(spec: &OfficialCliSpec) -> Option<PathBuf> {
    // 10.9.6 (owner, 18-dic): the Claude Code that the Claude app brings comes first, like Codex inside the ChatGPT app; a separate CLI
    // only when the app is not there.
    if spec.id == "claude" {
        if let Some(hit) = find_bundled_cli("claude") {
            return Some(hit);
        }
    }
    if let Some(hit) = find_in_path(spec.bins) {
        return Some(hit);
    }
    let mut cands: Vec<PathBuf> = Vec::new();
    #[cfg(windows)]
    {
        for rel in spec.win_localappdata {
            push_env_path(&mut cands, "LOCALAPPDATA", rel);
        }
        for rel in spec.win_appdata {
            push_env_path(&mut cands, "APPDATA", rel);
        }
        for rel in spec.win_userprofile {
            push_env_path(&mut cands, "USERPROFILE", rel);
        }
        if let Some(nvm_dir) = std::env::var_os("NVM_SYMLINK") {
            for &b in spec.bins {
                for ext in ["cmd", "exe"] {
                    cands.push(PathBuf::from(&nvm_dir).join(format!("{}.{}", b, ext)));
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        for p in spec.macos_paths {
            cands.push(PathBuf::from(p));
        }
        for &b in spec.bins {
            push_env_path(&mut cands, "HOME", &format!(".local/bin/{}", b));
            push_env_path(&mut cands, "HOME", &format!(".npm-global/bin/{}", b));
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for p in spec.linux_paths {
            cands.push(PathBuf::from(p));
        }
        for &b in spec.bins {
            push_env_path(&mut cands, "HOME", &format!(".local/bin/{}", b));
            push_env_path(&mut cands, "HOME", &format!(".npm-global/bin/{}", b));
        }
    }
    first_existing_path(&cands).or_else(|| find_bundled_cli(spec.id))
}

/// v10.9.0: is the CLI signed in? Only the exit code is read (never its output, which may carry the account's email).
async fn cli_signed_in(id: &str, bin: &Path) -> Option<bool> {
    let args: Vec<String> = match id {
        "claude" => vec!["auth".into(), "status".into()],
        "codex" => vec!["login".into(), "status".into()],
        _ => return None,
    };
    let mut cmd = build_tokio_process_command(bin, &args);
    cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    match tokio::time::timeout(Duration::from_millis(4000), cmd.status()).await {
        Ok(Ok(st)) => Some(st.success()),
        _ => None,
    }
}

/// v10.9.0: «Iniciar sesión» opens a terminal with the CLI's own sign-in; the page checks again when the window gets focus back.
#[tauri::command]
async fn open_cli_login(id: String) -> Result<Value, String> {
    let spec = OFFICIAL_CLI_SPECS.iter().find(|s| s.id == id).ok_or_else(|| "Unknown CLI".to_string())?;
    let bin = find_official_cli_binary(spec).ok_or_else(|| format!("{} is not on this computer", spec.name))?;
    let verb: &[&str] = match spec.id {
        "claude" => &["auth", "login"],
        "codex" => &["login"],
        "antigravity" => &["login"],
        _ => &[],
    };
    #[cfg(windows)]
    {
        let mut c = std::process::Command::new("cmd");
        c.arg("/C").arg("start").arg("NEO").arg("cmd").arg("/K").arg(&bin);
        for v in verb { c.arg(v); }
        c.spawn().map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    {
        let line = format!("'{}' {}", bin.to_string_lossy().replace('\'', "'\\''"), verb.join(" "));
        let script = format!("tell application \"Terminal\" to do script \"{}\"", line.replace('"', "\\\""));
        std::process::Command::new("osascript").arg("-e").arg(script).arg("-e").arg("tell application \"Terminal\" to activate")
            .spawn().map_err(|e| e.to_string())?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut c = std::process::Command::new("x-terminal-emulator");
        c.arg("-e").arg(&bin);
        for v in verb { c.arg(v); }
        c.spawn().map_err(|e| e.to_string())?;
    }
    Ok(json!({ "ok": true }))
}

#[tauri::command]
async fn bridge_start(folder: String, lang: Option<String>) -> Result<Value, String> {
    let es = !lang.unwrap_or_default().to_lowercase().starts_with("en");
    bridge::start(PathBuf::from(folder), es).await
}

#[tauri::command]
fn bridge_stop() -> Value {
    json!({ "ok": true, "was_on": bridge::stop() })
}

#[tauri::command]
fn bridge_status() -> Value {
    bridge::status()
}

async fn probe_official_cli_spec(spec: &OfficialCliSpec) -> OfficialCliBridge {
    let Some(bin_path) = find_official_cli_binary(spec) else {
        return OfficialCliBridge {
            id: spec.id.to_string(),
            name: spec.name.to_string(),
            installed: false,
            version: None,
            path: None,
            channel: Some(spec.channel.to_string()),
            error: None,
            source: None,
            signed_in: None,
        };
    };

    let display_path = clean_display_path(&bin_path);
    let from_app = find_in_path(spec.bins).as_ref() != Some(&bin_path)
        && find_bundled_cli(spec.id).as_ref() == Some(&bin_path);
    let signed_in = cli_signed_in(spec.id, &bin_path).await;
    let mut cmd = build_tokio_process_command(&bin_path, &["--version".to_string()]);
    let version = match tokio::time::timeout(Duration::from_millis(1500), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            stdout
                .lines()
                .chain(stderr.lines())
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(|l| l.chars().take(120).collect::<String>())
        }
        _ => None,
    };

    OfficialCliBridge {
        id: spec.id.to_string(),
        name: spec.name.to_string(),
        installed: true,
        version,
        path: Some(display_path),
        channel: Some(spec.channel.to_string()),
        error: None,
        source: Some(if from_app { "desktop_app".to_string() } else { "path".to_string() }),
        signed_in,
    }
}

#[tauri::command]
async fn detect_official_cli_bridges() -> Result<Vec<OfficialCliBridge>, String> {
    let mut results = Vec::with_capacity(OFFICIAL_CLI_SPECS.len());
    for spec in OFFICIAL_CLI_SPECS {
        results.push(probe_official_cli_spec(spec).await);
    }
    Ok(results)
}

pub fn build_official_cli_args(bridge_id: &str, prompt: &str) -> Result<Vec<String>, String> {
    let trimmed = prompt.trim();
    if trimmed.is_empty() {
        return Err("Prompt cannot be empty".to_string());
    }
    match bridge_id {
        "claude" => Ok(vec!["-p".to_string(), trimmed.to_string()]),
        // v10.9.1 · outside a git folder Codex refuses to run without this flag (the «Run» of the bridge test did nothing)
        "codex" => Ok(vec!["exec".to_string(), "--skip-git-repo-check".to_string(), trimmed.to_string()]),
        "gemini" => Ok(vec!["-p".to_string(), trimmed.to_string()]),
        "antigravity" => Ok(vec!["--disable-slash-commands".to_string(), format!("--print={}", trimmed)]),
        _ => Err(format!("Unsupported official CLI bridge: {}", bridge_id)),
    }
}

#[tauri::command]
async fn run_official_cli_bridge(
    app: AppHandle,
    state: State<'_, DesktopState>,
    bridge: String,
    prompt: String,
    cwd: Option<String>,
) -> Result<OfficialCliRunResult, String> {
    let perm = read_local_pc_permission(&app);
    if !perm.granted {
        return Err("Local PC permission has not been granted yet. Enable it in Connections (Local Mode).".to_string());
    }
    let bridge_id = bridge.trim().to_ascii_lowercase();
    let spec = OFFICIAL_CLI_SPECS
        .iter()
        .find(|s| s.id == bridge_id)
        .ok_or_else(|| format!("Unsupported official CLI bridge: {}", bridge_id))?;

    let mut args = build_official_cli_args(&bridge_id, &prompt)?;

    let Some(bin_path) = find_official_cli_binary(spec) else {
        return Ok(OfficialCliRunResult {
            ok: false,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: Some(format!("{} is not installed on this device", spec.name)),
            cloud_credits_charged: 0,
        });
    };

    let cwd_dir: Option<PathBuf> = if let Some(ref c) = cwd {
        let trimmed = c.trim();
        if trimmed.is_empty() {
            None
        } else {
            let p = PathBuf::from(trimmed);
            if !p.is_dir() {
                return Err(format!("Working directory does not exist: {}", trimmed));
            }
            Some(p)
        }
    } else {
        state
            .workspace_dir
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .or_else(|| {
                perm.workspace_dir
                    .as_deref()
                    .map(PathBuf::from)
                    .filter(|p| p.is_dir())
            })
    };
    args.extend(crate::hands::trust_args(&bridge_id, &bin_path).await);

    ACTIVE_LOCAL_TASKS.fetch_add(1, Ordering::SeqCst);
    let mut cmd = build_tokio_process_command(&bin_path, &args);
    if let Some(dir) = cwd_dir {
        cmd.current_dir(dir);
    }
    cmd.stdin(std::process::Stdio::null());   // v10.9.1 · a CLI that waits for input never hangs the test
    // Never read, extract, or override the user's official CLI OAuth session; rely strictly on local CLI session.
    let out_res = tokio::time::timeout(Duration::from_secs(120), cmd.output()).await;
    ACTIVE_LOCAL_TASKS.fetch_sub(1, Ordering::SeqCst);

    match out_res {
        Ok(Ok(output)) => {
            let stdout: String = String::from_utf8_lossy(&output.stdout).chars().take(24000).collect();
            let stderr: String = String::from_utf8_lossy(&output.stderr).chars().take(12000).collect();
            let ok = output.status.success();
            let error = if ok {
                None
            } else if !stderr.trim().is_empty() {
                Some(stderr.trim().chars().take(400).collect())
            } else {
                Some(format!("{} exited with code {:?}", spec.name, output.status.code()))
            };
            Ok(OfficialCliRunResult {
                ok,
                exit_code: output.status.code(),
                stdout,
                stderr,
                error,
                cloud_credits_charged: 0,
            })
        }
        Ok(Err(e)) => Ok(OfficialCliRunResult {
            ok: false,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: Some(format!("Failed to launch {}: {}", spec.name, e)),
            cloud_credits_charged: 0,
        }),
        Err(_) => Ok(OfficialCliRunResult {
            ok: false,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: Some(format!("{} timed out after 120s", spec.name)),
            cloud_credits_charged: 0,
        }),
    }
}

fn read_json_list_at<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Vec<T>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Could not read {}: {}", path.display(), e))?;
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<T>>(&raw)
        .map_err(|e| format!("Invalid JSON in {}: {}", path.display(), e))
}

fn write_json_list_at<T: Serialize>(path: &Path, items: &[T]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Could not create directory ({}): {}",
                parent.display(),
                e
            )
        })?;
    }
    let body = serde_json::to_string_pretty(items).map_err(|e| e.to_string())?;
    fs::write(path, body).map_err(|e| format!("Could not write {}: {}", path.display(), e))
}

fn upsert_json_item_at<T, F>(path: &Path, item: T, id_of: F) -> Result<T, String>
where
    T: Serialize + for<'de> Deserialize<'de> + Clone,
    F: Fn(&T) -> &str,
{
    let mut items: Vec<T> = read_json_list_at(path).unwrap_or_default();
    let target_id = id_of(&item).to_string();
    if let Some(pos) = items.iter().position(|existing| id_of(existing) == target_id) {
        items[pos] = item.clone();
    } else {
        items.push(item.clone());
    }
    write_json_list_at(path, &items)?;
    Ok(item)
}

fn delete_json_item_at<T, F>(path: &Path, id: &str, id_of: F) -> Result<bool, String>
where
    T: Serialize + for<'de> Deserialize<'de>,
    F: Fn(&T) -> &str,
{
    let target = id.trim();
    if target.is_empty() || !path.exists() {
        return Ok(false);
    }
    let mut items: Vec<T> = read_json_list_at(path)?;
    let before = items.len();
    items.retain(|it| id_of(it) != target);
    if items.len() == before {
        return Ok(false);
    }
    write_json_list_at(path, &items)?;
    Ok(true)
}

pub fn list_custom_mcps_at(path: &Path) -> Result<Vec<CustomMcpServer>, String> {
    read_json_list_at(path)
}

pub fn save_custom_mcp_at(
    path: &Path,
    mut server: CustomMcpServer,
) -> Result<CustomMcpServer, String> {
    server.id = server.id.trim().to_string();
    server.name = server.name.trim().to_string();
    server.kind = server.kind.trim().to_ascii_lowercase();
    if server.id.is_empty() || server.name.is_empty() {
        return Err("Custom MCP id and name are required".to_string());
    }
    match server.kind.as_str() {
        "url" => {
            let raw_url = server
                .url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "MCP URL is required when kind is 'url'".to_string())?;
            let safe_url = validate_external_url(raw_url)?;
            server.url = Some(safe_url);
            server.command = None;
            server.args.clear();
        }
        "command" => {
            let raw_cmd = server
                .command
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "MCP command is required when kind is 'command'".to_string())?
                .to_string();
            let clean_args: Vec<String> = server
                .args
                .iter()
                .map(|a| a.trim().to_string())
                .filter(|a| !a.is_empty())
                .collect();
            if let Some(reason) = check_destructive_command(&raw_cmd, &clean_args) {
                return Err(format!("Blocked unsafe MCP command: {}", reason));
            }
            server.command = Some(raw_cmd);
            server.args = clean_args;
            server.url = None;
        }
        other => {
            return Err(format!("Unsupported MCP kind '{}': expected 'command' or 'url'", other));
        }
    }
    upsert_json_item_at(path, server, |s| &s.id)
}

pub fn delete_custom_mcp_at(path: &Path, id: &str) -> Result<bool, String> {
    delete_json_item_at::<CustomMcpServer, _>(path, id, |s| &s.id)
}

fn extract_mcp_tool_names(val: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = val
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
    {
        for item in arr {
            if let Some(name) = item.get("name").and_then(|n| n.as_str()) {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
        }
    }
    out
}

fn parse_mcp_json_or_sse(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Some(v);
    }
    for line in trimmed.lines() {
        let l = line.trim();
        if let Some(payload) = l.strip_prefix("data:") {
            let p = payload.trim();
            if !p.is_empty() && p != "[DONE]" {
                if let Ok(v) = serde_json::from_str::<Value>(p) {
                    return Some(v);
                }
            }
        }
    }
    None
}

pub async fn test_custom_mcp_server(server: &CustomMcpServer) -> CustomMcpTestResult {
    let started = std::time::Instant::now();
    let elapsed_ms = || Some(started.elapsed().as_millis() as u64);

    match server.kind.trim().to_ascii_lowercase().as_str() {
        "url" => {
            let raw_url = server.url.as_deref().unwrap_or("").trim();
            let safe_url = match validate_external_url(raw_url) {
                Ok(u) => u,
                Err(e) => {
                    return CustomMcpTestResult {
                        ok: false,
                        tools: vec![],
                        latency_ms: elapsed_ms(),
                        error: Some(e),
                    };
                }
            };
            let client = match reqwest::Client::builder()
                .timeout(Duration::from_secs(4))
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    return CustomMcpTestResult {
                        ok: false,
                        tools: vec![],
                        latency_ms: elapsed_ms(),
                        error: Some(e.to_string()),
                    };
                }
            };

            let init_body = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {
                        "name": "neo-desktop",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }
            });

            let post_res = client
                .post(&safe_url)
                .header("Accept", "application/json, text/event-stream")
                .json(&init_body)
                .send()
                .await;

            match post_res {
                Ok(resp) if resp.status().is_success() => {
                    let session_id = resp
                        .headers()
                        .get("mcp-session-id")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let text = resp.text().await.unwrap_or_default();
                    let mut tools = Vec::new();
                    if let Some(parsed) = parse_mcp_json_or_sse(&text) {
                        if let Some(err_obj) = parsed.get("error") {
                            return CustomMcpTestResult {
                                ok: false,
                                tools,
                                latency_ms: elapsed_ms(),
                                error: Some(err_obj.to_string()),
                            };
                        }
                        tools = extract_mcp_tool_names(&parsed);
                    }
                    if tools.is_empty() {
                        let mut tools_req = client
                            .post(&safe_url)
                            .header("Accept", "application/json, text/event-stream")
                            .json(&json!({
                                "jsonrpc": "2.0",
                                "id": 2,
                                "method": "tools/list",
                                "params": {}
                            }));
                        if let Some(ref sid) = session_id {
                            tools_req = tools_req.header("Mcp-Session-Id", sid);
                        }
                        if let Ok(tr) = tools_req.send().await {
                            if tr.status().is_success() {
                                let t_txt = tr.text().await.unwrap_or_default();
                                if let Some(t_val) = parse_mcp_json_or_sse(&t_txt) {
                                    tools = extract_mcp_tool_names(&t_val);
                                }
                            }
                        }
                    }
                    CustomMcpTestResult {
                        ok: true,
                        tools,
                        latency_ms: elapsed_ms(),
                        error: None,
                    }
                }
                Ok(resp) if matches!(resp.status().as_u16(), 400 | 404 | 405 | 406) => {
                    let status_code = resp.status();
                    match client
                        .get(&safe_url)
                        .header("Accept", "text/event-stream, application/json")
                        .send()
                        .await
                    {
                        Ok(get_resp) if get_resp.status().is_success() => CustomMcpTestResult {
                            ok: true,
                            tools: vec![],
                            latency_ms: elapsed_ms(),
                            error: None,
                        },
                        Ok(get_resp) => CustomMcpTestResult {
                            ok: false,
                            tools: vec![],
                            latency_ms: elapsed_ms(),
                            error: Some(format!("MCP HTTP {} / GET {}", status_code, get_resp.status())),
                        },
                        Err(e) => CustomMcpTestResult {
                            ok: false,
                            tools: vec![],
                            latency_ms: elapsed_ms(),
                            error: Some(e.to_string()),
                        },
                    }
                }
                Ok(resp) => CustomMcpTestResult {
                    ok: false,
                    tools: vec![],
                    latency_ms: elapsed_ms(),
                    error: Some(format!("MCP HTTP {}", resp.status())),
                },
                Err(e) => CustomMcpTestResult {
                    ok: false,
                    tools: vec![],
                    latency_ms: elapsed_ms(),
                    error: Some(format!("Could not reach MCP URL: {}", e)),
                },
            }
        }
        "command" => {
            use std::process::Stdio;
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

            let raw_cmd = server.command.as_deref().unwrap_or("").trim();
            if raw_cmd.is_empty() {
                return CustomMcpTestResult {
                    ok: false,
                    tools: vec![],
                    latency_ms: elapsed_ms(),
                    error: Some("Missing MCP command".to_string()),
                };
            }
            if let Some(reason) = check_destructive_command(raw_cmd, &server.args) {
                return CustomMcpTestResult {
                    ok: false,
                    tools: vec![],
                    latency_ms: elapsed_ms(),
                    error: Some(format!("Blocked unsafe MCP command: {}", reason)),
                };
            }
            let mut cmd = build_tokio_shell_or_bin_command(raw_cmd, &server.args);
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    return CustomMcpTestResult {
                        ok: false,
                        tools: vec![],
                        latency_ms: elapsed_ms(),
                        error: Some(format!("Failed to start MCP command '{}': {}", raw_cmd, e)),
                    };
                }
            };

            if let Some(mut stdin) = child.stdin.take() {
                let init_line = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {
                            "name": "neo-desktop",
                            "version": env!("CARGO_PKG_VERSION"),
                        }
                    }
                })
                .to_string();
                let notif_line = json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized"
                })
                .to_string();
                let tools_line = json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/list",
                    "params": {}
                })
                .to_string();
                let payload = format!("{}\n{}\n{}\n", init_line, notif_line, tools_line);
                let _ = stdin.write_all(payload.as_bytes()).await;
                let _ = stdin.flush().await;
            }

            let mut tools: Vec<String> = Vec::new();
            let mut got_jsonrpc = false;
            let mut rpc_error: Option<String> = None;

            if let Some(stdout) = child.stdout.take() {
                let mut reader = BufReader::new(stdout).lines();
                let deadline = tokio::time::Instant::now() + Duration::from_millis(3500);
                loop {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let line_res = tokio::time::timeout(
                        deadline.saturating_duration_since(now),
                        reader.next_line(),
                    )
                    .await;
                    match line_res {
                        Ok(Ok(Some(line))) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                                if v.get("jsonrpc").is_some() || v.get("result").is_some() {
                                    got_jsonrpc = true;
                                }
                                if let Some(err_obj) = v.get("error") {
                                    rpc_error = Some(err_obj.to_string());
                                    break;
                                }
                                let found = extract_mcp_tool_names(&v);
                                if !found.is_empty() {
                                    tools = found;
                                    break;
                                }
                                if v.get("id").and_then(|x| x.as_i64()) == Some(2) {
                                    break;
                                }
                            }
                        }
                        _ => break,
                    }
                }
            }

            let _ = child.kill().await;

            if let Some(err) = rpc_error {
                return CustomMcpTestResult {
                    ok: false,
                    tools,
                    latency_ms: elapsed_ms(),
                    error: Some(err),
                };
            }
            if got_jsonrpc {
                CustomMcpTestResult {
                    ok: true,
                    tools,
                    latency_ms: elapsed_ms(),
                    error: None,
                }
            } else {
                CustomMcpTestResult {
                    ok: false,
                    tools,
                    latency_ms: elapsed_ms(),
                    error: Some("Stdio MCP server did not return a JSON-RPC handshake response".to_string()),
                }
            }
        }
        other => CustomMcpTestResult {
            ok: false,
            tools: vec![],
            latency_ms: elapsed_ms(),
            error: Some(format!("Unsupported MCP kind: {}", other)),
        },
    }
}

#[tauri::command]
fn list_custom_mcps(app: AppHandle) -> Result<Vec<CustomMcpServer>, String> {
    let path = app_data_root_dir(&app)?.join(CUSTOM_MCPS_FILE);
    list_custom_mcps_at(&path)
}

#[tauri::command]
fn save_custom_mcp(
    app: AppHandle,
    server: CustomMcpServer,
) -> Result<CustomMcpServer, String> {
    let path = app_data_root_dir(&app)?.join(CUSTOM_MCPS_FILE);
    save_custom_mcp_at(&path, server)
}

#[tauri::command]
fn delete_custom_mcp(app: AppHandle, id: String) -> Result<bool, String> {
    let path = app_data_root_dir(&app)?.join(CUSTOM_MCPS_FILE);
    delete_custom_mcp_at(&path, &id)
}

#[tauri::command]
async fn test_custom_mcp(app: AppHandle, id: String) -> Result<CustomMcpTestResult, String> {
    let path = app_data_root_dir(&app)?.join(CUSTOM_MCPS_FILE);
    let servers = list_custom_mcps_at(&path)?;
    let target = servers
        .into_iter()
        .find(|s| s.id == id.trim())
        .ok_or_else(|| format!("Custom MCP '{}' not found", id))?;
    Ok(test_custom_mcp_server(&target).await)
}

pub fn list_github_repos_at(path: &Path) -> Result<Vec<GithubRepoLink>, String> {
    read_json_list_at(path)
}

pub fn save_github_repo_at(
    path: &Path,
    mut repo: GithubRepoLink,
) -> Result<GithubRepoLink, String> {
    repo.id = repo.id.trim().to_string();
    let trimmed_url = repo.url.trim().to_string();
    if repo.id.is_empty() || trimmed_url.is_empty() {
        return Err("GitHub repo id and URL are required".to_string());
    }
    repo.url = validate_external_url(&trimmed_url)?;
    repo.branch = repo
        .branch
        .map(|b| b.trim().to_string())
        .filter(|b| !b.is_empty());
    repo.local_path = repo
        .local_path
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty());
    upsert_json_item_at(path, repo, |r| &r.id)
}

pub fn delete_github_repo_at(path: &Path, id: &str) -> Result<bool, String> {
    delete_json_item_at::<GithubRepoLink, _>(path, id, |r| &r.id)
}

#[tauri::command]
fn list_github_repos(app: AppHandle) -> Result<Vec<GithubRepoLink>, String> {
    let path = app_data_root_dir(&app)?.join(GITHUB_REPOS_FILE);
    list_github_repos_at(&path)
}

#[tauri::command]
fn save_github_repo(
    app: AppHandle,
    repo: GithubRepoLink,
) -> Result<GithubRepoLink, String> {
    let path = app_data_root_dir(&app)?.join(GITHUB_REPOS_FILE);
    save_github_repo_at(&path, repo)
}

#[tauri::command]
fn delete_github_repo(app: AppHandle, id: String) -> Result<bool, String> {
    let path = app_data_root_dir(&app)?.join(GITHUB_REPOS_FILE);
    delete_github_repo_at(&path, &id)
}

pub fn list_local_skills_at(path: &Path) -> Result<Vec<LocalSkill>, String> {
    read_json_list_at(path)
}

pub fn save_local_skill_at(
    path: &Path,
    mut skill: LocalSkill,
) -> Result<LocalSkill, String> {
    skill.id = skill.id.trim().to_string();
    skill.name = skill.name.trim().to_string();
    skill.path = skill.path.trim().to_string();
    if skill.id.is_empty() || skill.name.is_empty() || skill.path.is_empty() {
        return Err("Local skill id, name, and path are required".to_string());
    }
    skill.description = skill
        .description
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty());
    upsert_json_item_at(path, skill, |s| &s.id)
}

pub fn delete_local_skill_at(path: &Path, id: &str) -> Result<bool, String> {
    delete_json_item_at::<LocalSkill, _>(path, id, |s| &s.id)
}

#[tauri::command]
fn list_local_skills(app: AppHandle) -> Result<Vec<LocalSkill>, String> {
    let path = app_data_root_dir(&app)?.join(LOCAL_SKILLS_FILE);
    list_local_skills_at(&path)
}

#[tauri::command]
fn save_local_skill(app: AppHandle, skill: LocalSkill) -> Result<LocalSkill, String> {
    let path = app_data_root_dir(&app)?.join(LOCAL_SKILLS_FILE);
    save_local_skill_at(&path, skill)
}

#[tauri::command]
fn delete_local_skill(app: AppHandle, id: String) -> Result<bool, String> {
    let path = app_data_root_dir(&app)?.join(LOCAL_SKILLS_FILE);
    delete_local_skill_at(&path, &id)
}

// -- Ola 7B: Unified Auto-Updater v10.7.0 (Desktop + Browser, non-blocking 4.5s timeout) --

pub fn current_update_channel() -> &'static str {
    if browser::app_profile_value() == browser::PROFILE_BROWSER {
        "browser"
    } else {
        "desktop"
    }
}

pub fn build_app_update_info(
    channel: &str,
    available: bool,
    latest_version: Option<String>,
    notes: Option<String>,
    pub_date: Option<String>,
) -> AppUpdateInfo {
    AppUpdateInfo {
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        channel: Some(channel.to_string()),
        available: Some(available),
        latest_version,
        notes,
        pub_date,
    }
}

pub fn compute_download_progress(downloaded: usize, total: Option<u64>) -> Option<f64> {
    let total_bytes = total.filter(|&t| t > 0)?;
    let pct = (downloaded as f64 / total_bytes as f64) * 100.0;
    Some(pct.clamp(0.0, 100.0))
}

fn emit_update_status(
    app: &AppHandle,
    phase: &str,
    version: Option<&str>,
    progress: Option<f64>,
    message: Option<&str>,
) {
    let ev = UpdateStatusEvent {
        phase: phase.to_string(),
        version: version.map(str::to_string),
        progress,
        message: message.map(str::to_string),
    };
    let _ = app.emit("neo-update-status", ev);
}

#[tauri::command]
fn get_app_update_info(state: State<'_, DesktopState>) -> Result<AppUpdateInfo, String> {
    if let Ok(guard) = state.last_update_info.lock() {
        if let Some(ref cached) = *guard {
            return Ok(cached.clone());
        }
    }
    Ok(build_app_update_info(
        current_update_channel(),
        false,
        None,
        None,
        None,
    ))
}

#[tauri::command]
async fn check_app_update(
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<AppUpdateInfo, String> {
    use tauri_plugin_updater::UpdaterExt;
    let channel = current_update_channel();
    emit_update_status(&app, "checking", None, None, None);

    let updater = app.updater().map_err(|e| {
        let msg = format!("Updater unavailable: {}", e);
        emit_update_status(&app, "error", None, None, Some(&msg));
        msg
    })?;

    let check_res = tokio::time::timeout(
        Duration::from_millis(APP_UPDATE_CHECK_TIMEOUT_MS),
        updater.check(),
    )
    .await;

    match check_res {
        Ok(Ok(Some(update))) => {
            let info = build_app_update_info(
                channel,
                true,
                Some(update.version.clone()),
                update.body.clone(),
                update.date.map(|d| d.to_string()),
            );
            if let Ok(mut guard) = state.last_update_info.lock() {
                *guard = Some(info.clone());
            }
            emit_update_status(
                &app,
                "available",
                Some(&update.version),
                None,
                update.body.as_deref(),
            );
            Ok(info)
        }
        Ok(Ok(None)) => {
            let info = build_app_update_info(channel, false, None, None, None);
            if let Ok(mut guard) = state.last_update_info.lock() {
                *guard = Some(info.clone());
            }
            emit_update_status(&app, "up_to_date", None, None, None);
            Ok(info)
        }
        Ok(Err(e)) => {
            let msg = format!("Update check failed: {}", e);
            emit_update_status(&app, "error", None, None, Some(&msg));
            Err(msg)
        }
        Err(_) => {
            let msg = format!(
                "Update check timed out after {}ms",
                APP_UPDATE_CHECK_TIMEOUT_MS
            );
            emit_update_status(&app, "error", None, None, Some(&msg));
            Err(msg)
        }
    }
}

#[tauri::command]
async fn install_app_update_and_relaunch(app: AppHandle) -> Result<bool, String> {
    use tauri_plugin_updater::UpdaterExt;
    emit_update_status(&app, "checking", None, None, None);

    let updater = app
        .updater()
        .map_err(|e| format!("Updater unavailable: {}", e))?;
    let update = tokio::time::timeout(
        Duration::from_millis(APP_UPDATE_CHECK_TIMEOUT_MS),
        updater.check(),
    )
    .await
    .map_err(|_| {
        format!(
            "Update check timed out after {}ms",
            APP_UPDATE_CHECK_TIMEOUT_MS
        )
    })?
    .map_err(|e| format!("Update check failed: {}", e))?;

    let Some(update) = update else {
        emit_update_status(&app, "up_to_date", None, None, None);
        return Ok(false);
    };

    let target_ver = update.version.clone();
    emit_update_status(&app, "downloading", Some(&target_ver), Some(0.0), None);

    let mut downloaded: usize = 0;
    let mut last_pct_step: i32 = -1;
    let app_dl = app.clone();
    let ver_dl = target_ver.clone();
    let app_fin = app.clone();
    let ver_fin = target_ver.clone();

    update
        .download_and_install(
            move |chunk_len, total_len| {
                downloaded = downloaded.saturating_add(chunk_len);
                let pct = compute_download_progress(downloaded, total_len);
                let step = pct.map(|p| (p as i32) / 5).unwrap_or(0);
                if step != last_pct_step {
                    last_pct_step = step;
                    emit_update_status(&app_dl, "downloading", Some(&ver_dl), pct, None);
                }
            },
            move || {
                emit_update_status(&app_fin, "installing", Some(&ver_fin), Some(100.0), None);
            },
        )
        .await
        .map_err(|e| {
            let msg = format!("Update install failed: {}", e);
            emit_update_status(&app, "error", Some(&target_ver), None, Some(&msg));
            msg
        })?;

    emit_update_status(&app, "relaunching", Some(&target_ver), Some(100.0), None);
    #[allow(unreachable_code)]
    {
        app.restart();
        Ok(true)
    }
}

fn tell_still_working(app: &AppHandle) {
    #[cfg(desktop)]
    {
        use tauri_plugin_notification::NotificationExt;
        let _ = app
            .notification()
            .builder()
            .title("NEO sigue trabajando en segundo plano")
            .body("Minimizado a la bandeja del sistema mientras termina tu tarea local.")
            .show();
    }
}

fn show_main_window(app: &AppHandle) {
    HIDDEN_FOR_APP.store(false, Ordering::SeqCst);
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // v10.9.0 · Vía 2: `NEO neo-bridge next|reply|ping` is run by the person's open app in the bridged folder; it never opens a window
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(|s| s.as_str()) == Some("neo-bridge") {
        std::process::exit(bridge::run_cli(&argv));
    }
    tauri::Builder::default()
        .manage(DesktopState {
            workspace_dir: Mutex::new(None),
            oauth_pending: Mutex::new(HashMap::new()),
            latest_oauth_state: Mutex::new(None),
            last_update_info: Mutex::new(None),
            busy: std::sync::atomic::AtomicBool::new(false),
        })
        .manage(browser::BrowserTabs::default())   // Etapa 4: pestañas web nativas del Navegador NEO
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            handle_deep_link_args(app, &args);
            show_main_window(app);
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_updater::Builder::new().build())   // T22: signed updates from the public releases (latest.json)
        .plugin(tauri_plugin_process::init())
        .setup(|app| {
            let saved_perm = read_local_pc_permission(app.handle());
            if let Some(ref ws_str) = saved_perm.workspace_dir {
                let p = PathBuf::from(ws_str);
                if p.is_dir() {
                    let desktop_state = app.state::<DesktopState>();
                    if let Ok(mut guard) = desktop_state.workspace_dir.lock() {
                        *guard = Some(p);
                    };
                }
            }
            if browser::app_profile_value() == browser::PROFILE_BROWSER {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.set_title("NEO Browser");
                    let _ = w.eval("window.__NEO_APP_PROFILE__='browser';try{sessionStorage.setItem('neo.app.profile','browser')}catch(e){}");
                }
            }
            let startup_args: Vec<String> = std::env::args().collect();
            let startup_links = extract_deep_link_urls(&startup_args);
            if let Some(first_link) = startup_links.first() {
                if let Some(w) = app.get_webview_window("main") {
                    if let Ok(quoted) = serde_json::to_string(first_link) {
                        let _ = w.eval(&format!("window.__NEO_PENDING_DEEP_LINK__={};", quoted));
                    }
                }
            }
            browser::sweep_pending_revocations(app.handle());
            // Ola 7B: Non-blocking startup update check (4.5s timeout so offline never blocks)
            // enabled for BOTH NEO Desktop (cloud.neo.desktop) and NEO Browser (cloud.neo.browser).
            // Preserves 100% of app_data_dir, WebView profiles/sessions, OS keyring, and local folders.
            if std::env::var("NEO_DISABLE_UPDATER").ok().as_deref() != Some("1") {
                use tauri_plugin_updater::UpdaterExt;
                let handle = app.handle().clone();
                let channel = current_update_channel().to_string();
                tauri::async_runtime::spawn(async move {
                    if let Ok(updater) = handle.updater() {
                        if let Ok(Ok(Some(update))) = tokio::time::timeout(
                            Duration::from_millis(APP_UPDATE_CHECK_TIMEOUT_MS),
                            updater.check(),
                        )
                        .await
                        {
                            let target_ver = update.version.clone();
                            let info = build_app_update_info(
                                &channel,
                                true,
                                Some(target_ver.clone()),
                                update.body.clone(),
                                update.date.map(|d| d.to_string()),
                            );
                            if let Ok(mut guard) = handle.state::<DesktopState>().last_update_info.lock() {
                                *guard = Some(info);
                            }
                            emit_update_status(
                                &handle,
                                "available",
                                Some(&target_ver),
                                None,
                                update.body.as_deref(),
                            );
                            // v10.9.1 · never in the middle of a My PC job: wait until nothing runs (the person can still
                            // install it by hand from the update notice, which says that a job is running)
                            let mut waited = 0u32;
                            while handle.state::<DesktopState>().busy.load(std::sync::atomic::Ordering::SeqCst) {
                                if waited == 0 {
                                    emit_update_status(&handle, "waiting_job", Some(&target_ver), None, None);
                                }
                                waited = waited.saturating_add(1);
                                tokio::time::sleep(Duration::from_secs(15)).await;
                            }
                            // a short grace period so a job that is about to start a new turn is not cut either
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            if handle.state::<DesktopState>().busy.load(std::sync::atomic::Ordering::SeqCst) {
                                return;
                            }
                            let h_dl = handle.clone();
                            let v_dl = target_ver.clone();
                            let h_fin = handle.clone();
                            let v_fin = target_ver.clone();
                            let mut downloaded: usize = 0;
                            let mut last_step: i32 = -1;
                            if update
                                .download_and_install(
                                    move |chunk_len, total_len| {
                                        downloaded = downloaded.saturating_add(chunk_len);
                                        let pct = compute_download_progress(downloaded, total_len);
                                        let step = pct.map(|p| (p as i32) / 5).unwrap_or(0);
                                        if step != last_step {
                                            last_step = step;
                                            emit_update_status(&h_dl, "downloading", Some(&v_dl), pct, None);
                                        }
                                    },
                                    move || {
                                        emit_update_status(&h_fin, "installing", Some(&v_fin), Some(100.0), None);
                                    },
                                )
                                .await
                                .is_ok()
                            {
                                emit_update_status(&handle, "relaunching", Some(&target_ver), Some(100.0), None);
                                handle.restart();
                            }
                        }
                    }
                });
            }
            let open_i = MenuItem::with_id(app, "open", "Abrir NEO", true, None::<&str>)?;
            let status_i = MenuItem::with_id(
                app,
                "status",
                "Estado de Mi PC (Ollama / ComfyUI)",
                true,
                None::<&str>,
            )?;
            let quit_i = MenuItem::with_id(app, "quit", "Salir completamente", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_i, &status_i, &quit_i])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("NEO · Arnés Local & Cloud")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => show_main_window(app),
                    "status" => {
                        show_main_window(app);
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.eval("window.location.assign('/app/connections');");
                        }
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _ = tray_builder.build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            let of_app = |l: &str| l.starts_with("alone-") || l.starts_with("app-");
            let apps_open = || window.app_handle().webview_windows().keys().any(|l| of_app(l) && l != window.label());
            if matches!(event, WindowEvent::Destroyed) && of_app(window.label()) && !apps_open() && HIDDEN_FOR_APP.swap(false, Ordering::SeqCst) {
                let app = window.app_handle();
                if ACTIVE_LOCAL_TASKS.load(Ordering::SeqCst) > 0 || app.state::<DesktopState>().busy.load(Ordering::SeqCst) {      // busy: also between two steps of a job
                    tell_still_working(app);
                } else {
                    app.exit(0);
                }
            }
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main" && ACTIVE_LOCAL_TASKS.load(Ordering::SeqCst) > 0 {      // an app's own window just closes
                    api.prevent_close();
                    let _ = window.hide();
                    tell_still_working(window.app_handle());
                } else if window.label() == "main" && apps_open() {
                    api.prevent_close();
                    HIDDEN_FOR_APP.store(true, Ordering::SeqCst);
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            save_local_key,
            delete_local_key,
            list_local_keys_status,
            get_local_pc_permission,
            grant_local_pc_permission,
            revoke_local_pc_permission,
            set_local_pc_full_access,
            open_external_url,
            prepare_browser_oauth,
            complete_browser_oauth,
            probe_local_compute,
            execute_local_model_step,
            pick_project_folder,
            scan_workspace_files,
            workspace_file_op,
            detect_official_cli_bridges,
            open_cli_login,
            bridge_start,
            bridge_stop,
            bridge_status,
            run_official_cli_bridge,
            list_custom_mcps,
            save_custom_mcp,
            delete_custom_mcp,
            test_custom_mcp,
            list_github_repos,
            save_github_repo,
            delete_github_repo,
            list_local_skills,
            save_local_skill,
            delete_local_skill,
            get_app_update_info,
            check_app_update,
            install_app_update_and_relaunch,
            hands::hands_exec,
            hands::hands_cancel,
            hands::hands_model,
            hands::cli_cu_turn,
            hands::hands_pick_folder,
            hands::hands_roots,
            hands::hands_included,
            desktop_set_busy,
            hands::set_local_pc_access,
            browser::app_profile,
            apps_window::app_window_open,
            apps_window::app_window_alone,
            apps_window::app_window_refresh,
            ollama_cu_turn,
            browser::browser_tab_open,
            browser::browser_tab_bounds,
            browser::browser_tabs_visible,
            browser::browser_tab_takeover,
            browser::browser_tab_close,
            browser::browser_tabs_list,
            browser::browser_tab_agent_may_act,
            browser::browser_profiles_list,
            browser::browser_revoke_project,
        ])
        .run(tauri::generate_context!())
        .expect("error while running NEO Desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_own_usage_reads_every_provider_and_invents_nothing() {
        let a = own_usage(&json!({"usage": {"input_tokens": 100, "output_tokens": 20}}));
        assert_eq!((a["input_tokens"].as_u64(), a["output_tokens"].as_u64(), a["cost_usd"].is_null()), (Some(100), Some(20), true));
        let g = own_usage(&json!({"usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 180}}));
        assert_eq!(g["output_tokens"].as_u64(), Some(80));
        let r = own_usage(&json!({"usage": {"prompt_tokens": 5, "completion_tokens": 1, "cost": 0.0123}}));
        assert_eq!(r["cost_usd"].as_f64(), Some(0.0123));
        assert!(own_usage(&json!({"id": "x"})).is_null());
    }

    #[test]
    fn test_ollama_context_holds_the_whole_prompt() {
        assert_eq!(ollama_num_ctx("", "hola", 1024), Ok(OLLAMA_MIN_CTX));
        // the prompt that used to be cut: about 6,000 tokens plus 8,192 for the answer
        assert_eq!(ollama_num_ctx(&"a".repeat(12_000), &"b".repeat(6_000), 8192), Ok(16_384));
        assert_eq!(ollama_num_ctx(&"a".repeat(30_000), &"b".repeat(10_000), 8192), Ok(32_768));
        assert_eq!(ollama_num_ctx("", &"á".repeat(120_000), 8192), Ok(65_536));
        assert!(ollama_num_ctx("", &"a".repeat(200_000), 8192).is_err());
    }

    #[test]
    fn test_native_keyring_roundtrip() {
        let provider = "gemini_ai_studio";
        let _ = delete_local_key(provider.to_string());
        let saved = save_local_key(provider.to_string(), "AIzaTestLocalKeyringOnly12345".to_string());
        assert_eq!(saved, Ok(true));
        let status = list_local_keys_status().expect("list_local_keys_status failed");
        assert_eq!(
            status.get(provider).and_then(|v| v.get("configured")).and_then(|b| b.as_bool()),
            Some(true)
        );
        let deleted = delete_local_key(provider.to_string());
        assert_eq!(deleted, Ok(true));
        let status_after = list_local_keys_status().expect("list_local_keys_status after delete failed");
        assert_eq!(
            status_after.get(provider).and_then(|v| v.get("configured")).and_then(|b| b.as_bool()),
            Some(false)
        );
    }

    #[test]
    fn test_workspace_file_op_rejects_traversal() {
        let tmp = std::env::temp_dir();
        let res = resolve_scoped_path(&tmp, "../outside.txt");
        assert!(res.is_err());
        let res_dot = resolve_scoped_path(&tmp, ".env");
        assert!(res_dot.is_err());
    }

    #[test]
    fn test_local_pc_permission_persistence_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "neo_perm_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1)
        ));
        let perm_file = dir.join(LOCAL_PC_PERMISSION_FILE);
        let initial = read_permission_at(&perm_file);
        assert!(!initial.granted);
        assert!(!initial.full_access);

        let granted = write_permission_at(
            &perm_file,
            true,
            Some("local_pc".to_string()),
            Some("test grant".to_string()),
        )
        .expect("grant permission failed");
        assert!(granted.granted);
        assert!(!granted.full_access);
        assert!(granted.granted_at.is_some());
        assert!(granted.revoked_at.is_none());

        let with_ws = write_workspace_dir_at(&perm_file, Some(r"C:\Users\demo\proj".to_string()))
            .expect("write workspace_dir failed");
        assert_eq!(with_ws.workspace_dir.as_deref(), Some(r"C:\Users\demo\proj"));

        let full_on = write_full_access_at(&perm_file, true).expect("enable full access failed");
        assert!(full_on.full_access);
        assert!(full_on.granted);
        assert_eq!(full_on.workspace_dir.as_deref(), Some(r"C:\Users\demo\proj"));

        let full_off = write_full_access_at(&perm_file, false).expect("disable full access failed");
        assert!(!full_off.full_access);
        assert!(full_off.granted);

        let _ = write_full_access_at(&perm_file, true).expect("re-enable full access failed");
        let reloaded = read_permission_at(&perm_file);
        assert!(reloaded.granted);
        assert!(reloaded.full_access);
        assert_eq!(reloaded.scope, "local_pc");

        let revoked = write_permission_at(&perm_file, false, None, None)
            .expect("revoke permission failed");
        assert!(!revoked.granted);
        assert!(!revoked.full_access);
        assert!(revoked.revoked_at.is_some());
        assert!(!read_permission_at(&perm_file).granted);
        assert!(!read_permission_at(&perm_file).full_access);

        // Legacy JSON without full_access/workspace_dir still deserializes cleanly
        let legacy_json = r#"{"granted":true,"granted_at":"2026-01-01T00:00:00Z","revoked_at":null,"scope":"local_pc","note":null}"#;
        let legacy: LocalPcPermissionState = serde_json::from_str(legacy_json).expect("legacy deserialization failed");
        assert!(legacy.granted);
        assert!(!legacy.full_access);
        assert!(legacy.workspace_dir.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_execute_local_command_blocks_destructive_patterns() {
        assert!(check_destructive_command("rm", &["-rf".into(), "/".into()]).is_some());
        assert!(check_destructive_command("rm -rf /*", &[]).is_some());
        assert!(check_destructive_command("format", &["C:".into()]).is_some());
        assert!(check_destructive_command("reg", &["delete".into(), "HKLM\\SYSTEM".into()]).is_some());
        assert!(check_destructive_command("mkfs.ext4", &["/dev/sda1".into()]).is_some());
        assert!(check_destructive_command("diskpart", &[]).is_some());

        // Normal dev/tool commands are neither destructive nor flagged for external confirmation
        assert!(check_destructive_command("python", &["--version".into()]).is_none());
        assert!(check_destructive_command("node", &["-v".into()]).is_none());
        assert!(check_destructive_command("git", &["status".into()]).is_none());
        assert!(command_requires_confirmation("python", &["--version".into()]).is_none());
        assert!(command_requires_confirmation("git", &["status".into()]).is_none());

        // Sensitive/irreversible external actions return confirmation flag
        assert!(command_requires_confirmation("git", &["push".into(), "origin".into(), "main".into()]).is_some());
        assert!(command_requires_confirmation("npm", &["publish".into()]).is_some());
        assert!(command_requires_confirmation("wrangler", &["deploy".into()]).is_some());
    }

    #[test]
    fn test_external_url_validation_and_deep_link_parsing() {
        assert!(validate_external_url("https://accounts.google.com/o/oauth2/v2/auth?a=1&b=2").is_ok());
        assert!(validate_external_url("http://127.0.0.1:54321/auth/callback").is_ok());
        assert!(validate_external_url("http://localhost:8080/auth/callback").is_ok());
        assert!(validate_external_url("http://example.com/phish").is_err());
        assert!(validate_external_url("http://localhost@evil.com/auth/callback").is_err());
        assert!(validate_external_url("javascript:alert(1)").is_err());
        assert!(validate_external_url("file:///C:/Windows/win.ini").is_err());
        assert!(validate_external_url("data:text/html,hi").is_err());

        let q = parse_query_params("/auth/callback?token=abc%2B123&vertical=studio&state=st_1");
        assert_eq!(q.get("token").map(String::as_str), Some("abc+123"));
        assert_eq!(q.get("vertical").map(String::as_str), Some("studio"));
        assert_eq!(q.get("state").map(String::as_str), Some("st_1"));

        let args = vec![
            "neo-browser.exe".to_string(),
            "neobrowser://auth/callback?token=tok1&state=s1".to_string(),
        ];
        assert_eq!(
            extract_deep_link_urls(&args),
            vec!["neobrowser://auth/callback?token=tok1&state=s1".to_string()]
        );

        let built = build_deep_link_callback_url("neobrowser", &[("token", Some("t 1")), ("vertical", Some("individual"))]);
        assert_eq!(built, "neobrowser://auth/callback?token=t%201&vertical=individual");
    }

    #[test]
    fn test_scan_workspace_files_and_clean_path() {
        assert_eq!(clean_display_path(Path::new("\\\\?\\C:\\Users\\demo\\proj")), "C:\\Users\\demo\\proj");
        assert_eq!(clean_display_path(Path::new("\\\\?\\UNC\\server\\share")), "\\\\server\\share");
        assert_eq!(clean_display_path(Path::new("/Users/demo/proj")), "/Users/demo/proj");

        let dir = std::env::temp_dir().join(format!(
            "neo_scan_ws_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).expect("mkdir src");
        fs::create_dir_all(dir.join("media")).expect("mkdir media");
        fs::create_dir_all(dir.join("node_modules/pkg")).expect("mkdir node_modules");
        fs::create_dir_all(dir.join("target/release")).expect("mkdir target");
        fs::create_dir_all(dir.join(".git")).expect("mkdir .git");
        fs::write(dir.join("src/main.rs"), "fn main() {}").expect("write main.rs");
        fs::write(dir.join("media/clip.mp4"), "video").expect("write clip.mp4");
        fs::write(dir.join("media/logo.png"), "img").expect("write logo.png");
        fs::write(dir.join("media/track.mp3"), "aud").expect("write track.mp3");
        fs::write(dir.join("notes.md"), "# notes").expect("write notes.md");
        fs::write(dir.join("scene.blend"), "blend").expect("write scene.blend");
        fs::write(dir.join(".env"), "SECRET=1").expect("write .env");
        fs::write(dir.join(".git/config"), "cfg").expect("write .git/config");
        fs::write(dir.join("node_modules/pkg/index.js"), "js").expect("write node_modules");
        fs::write(dir.join("target/release/app.bin"), "bin").expect("write target");

        let scanned = scan_workspace_dir_inner(&dir, Some(50), Some(4), None).expect("scan failed");
        assert_eq!(scanned.get("ok").and_then(|v| v.as_bool()), Some(true));
        assert!(!scanned
            .get("workspace_dir")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .starts_with("\\\\?\\"));
        let files = scanned.get("files").and_then(|v| v.as_array()).expect("files array");
        let rels: Vec<&str> = files
            .iter()
            .filter_map(|f| f.get("rel_path").and_then(|s| s.as_str()))
            .collect();
        assert!(rels.contains(&"src/main.rs"));
        assert!(rels.contains(&"media/clip.mp4"));
        assert!(rels.contains(&"notes.md"));
        assert!(rels.contains(&"scene.blend"));
        assert!(!rels.iter().any(|r| r.contains(".env") || r.contains(".git") || r.contains("node_modules") || r.contains("target")));

        let cat_of = |rp: &str| -> &str {
            files
                .iter()
                .find(|f| f.get("rel_path").and_then(|s| s.as_str()) == Some(rp))
                .and_then(|f| f.get("category").and_then(|s| s.as_str()))
                .unwrap_or("")
        };
        assert_eq!(cat_of("src/main.rs"), "code");
        assert_eq!(cat_of("media/clip.mp4"), "video");
        assert_eq!(cat_of("media/logo.png"), "image");
        assert_eq!(cat_of("media/track.mp3"), "audio");
        assert_eq!(cat_of("notes.md"), "doc");
        assert_eq!(cat_of("scene.blend"), "design");

        let filtered = scan_workspace_dir_inner(&dir, Some(2), Some(4), Some("media")).expect("filtered scan");
        assert_eq!(filtered.get("total_files").and_then(|v| v.as_u64()), Some(2));

        let capped = scan_workspace_dir_inner(&dir, Some(2), Some(4), None).expect("capped scan");
        assert_eq!(capped.get("truncated").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(capped.get("total_files").and_then(|v| v.as_u64()), Some(2));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_known_providers_include_wireflow_and_own_providers() {
        for expected in [
            "wireflow",
            "wireflow_mcp",
            "wireflow_mcp_url",
            "suno",
            "suno_mcp",
            "openai_api",
            "claude_api",
            "gemini_ai_studio",
            "grok_xai",
            "openrouter",
            "elevenlabs",
            "deepgram",
            "cartesia",
            "fal_ai",
            "replicate",
            "runway",
            "stability",
            "stability_ai",
            "ideogram",
            "recraft",
            "meshy",
            "tripo3d",
            "tavily",
            "exa",
            "firecrawl",
            "resend",
        ] {
            assert!(
                KNOWN_PROVIDERS.contains(&expected),
                "KNOWN_PROVIDERS missing {}",
                expected
            );
        }
    }

    #[test]
    fn test_pc_permission_alias_file_is_synced() {
        let dir = std::env::temp_dir().join(format!(
            "neo_perm_alias_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(2)
        ));
        let primary = dir.join(LOCAL_PC_PERMISSION_FILE);
        let alias = dir.join(PC_PERMISSION_ALIAS_FILE);
        let st = write_permission_at(&primary, true, Some("local_pc".into()), None).unwrap();
        assert!(st.granted);
        assert!(primary.is_file());
        assert!(alias.is_file());
        let from_alias = read_permission_at(&alias);
        assert!(from_alias.granted);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_oauth_callback_path_parsing_supports_both_routes() {
        assert!(is_oauth_callback_path("/callback"));
        assert!(is_oauth_callback_path("/auth/callback"));
        assert!(is_oauth_callback_path("/callback?token=abc&state=123"));
        assert!(is_oauth_callback_path("/auth/callback?access_token=xyz"));
        assert!(is_oauth_callback_path("/auth/callback/"));
        assert!(!is_oauth_callback_path("/favicon.ico"));
        assert!(!is_oauth_callback_path("/login"));
        assert!(!is_oauth_callback_path("/"));
    }

    #[test]
    fn test_official_cli_bridge_structs_and_args_zero_credits() {
        let bridge = OfficialCliBridge {
            id: "claude".to_string(),
            name: "Claude Code CLI".to_string(),
            installed: true,
            version: Some("1.0.0".to_string()),
            path: Some(r"C:\Users\demo\AppData\Roaming\npm\claude.cmd".to_string()),
            channel: Some("cli".to_string()),
            error: None,
            source: Some("path".to_string()),
            signed_in: None,
        };
        let b_json = serde_json::to_value(&bridge).unwrap();
        assert_eq!(b_json.get("id").and_then(|v| v.as_str()), Some("claude"));
        assert_eq!(b_json.get("installed").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(b_json.get("channel").and_then(|v| v.as_str()), Some("cli"));

        let run_res = OfficialCliRunResult {
            ok: true,
            exit_code: Some(0),
            stdout: "hello".to_string(),
            stderr: String::new(),
            error: None,
            cloud_credits_charged: 0,
        };
        let r_json = serde_json::to_value(&run_res).unwrap();
        assert_eq!(r_json.get("cloud_credits_charged").and_then(|v| v.as_u64()), Some(0));

        assert_eq!(
            build_official_cli_args("claude", "hi").unwrap(),
            vec!["-p".to_string(), "hi".to_string()]
        );
        assert_eq!(
            build_official_cli_args("codex", "hi").unwrap(),
            vec!["exec".to_string(), "--skip-git-repo-check".to_string(), "hi".to_string()]
        );
        assert_eq!(
            build_official_cli_args("gemini", "hi").unwrap(),
            vec!["-p".to_string(), "hi".to_string()]
        );
        assert!(build_official_cli_args("antigravity-acp", "hi").is_err());   // bloque 11: the fake bridge is gone
        assert!(build_official_cli_args("claude", "   ").is_err());
        assert!(is_claude_desktop_app(std::path::Path::new("C:/Users/a/AppData/Local/AnthropicClaude/claude.exe")));
        assert!(is_claude_desktop_app(std::path::Path::new("/Applications/Claude.app/Contents/MacOS/Claude")));
        assert!(!is_claude_desktop_app(std::path::Path::new("C:/Users/a/.local/bin/claude.exe")));
        assert!(build_official_cli_args("unknown", "hi").is_err());
        assert_eq!(build_official_cli_args("antigravity", " hi ").unwrap(), vec!["--disable-slash-commands".to_string(), "--print=hi".to_string()]);
        assert!(OFFICIAL_CLI_SPECS.iter().any(|s| s.id == "antigravity" && s.bins == ["agy"]));
    }

    #[test]
    fn test_custom_mcp_crud_and_http_probe() {
        let dir = std::env::temp_dir().join(format!(
            "neo_mcp_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(3)
        ));
        let path = dir.join(CUSTOM_MCPS_FILE);
        assert!(list_custom_mcps_at(&path).unwrap().is_empty());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = read_http_request_bytes(&mut stream);
                    let body = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"wireflow_run"}]}}"#;
                    write_http_response(&mut stream, "200 OK", "application/json", body, "");
                }
            }
        });

        let srv = CustomMcpServer {
            id: "wireflow-mcp".to_string(),
            name: "Wireflow MCP".to_string(),
            kind: "url".to_string(),
            command: None,
            args: vec![],
            url: Some(format!("http://127.0.0.1:{}/mcp", port)),
            enabled: true,
            preset: Some("wireflow".to_string()),
        };
        let saved = save_custom_mcp_at(&path, srv.clone()).unwrap();
        assert_eq!(saved.id, "wireflow-mcp");
        assert_eq!(list_custom_mcps_at(&path).unwrap().len(), 1);

        let rt = tokio::runtime::Runtime::new().unwrap();
        let probe = rt.block_on(test_custom_mcp_server(&saved));
        assert!(probe.ok);
        assert_eq!(probe.tools, vec!["wireflow_run".to_string()]);

        // Unsafe stdio command is blocked
        let bad_cmd = CustomMcpServer {
            id: "bad-mcp".to_string(),
            name: "Bad".to_string(),
            kind: "command".to_string(),
            command: Some("rm".to_string()),
            args: vec!["-rf".to_string(), "/".to_string()],
            url: None,
            enabled: true,
            preset: None,
        };
        assert!(save_custom_mcp_at(&path, bad_cmd).is_err());

        assert_eq!(delete_custom_mcp_at(&path, "wireflow-mcp").unwrap(), true);
        assert!(list_custom_mcps_at(&path).unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_github_repos_and_local_skills_crud() {
        let dir = std::env::temp_dir().join(format!(
            "neo_hub_crud_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(4)
        ));
        let gh_path = dir.join(GITHUB_REPOS_FILE);
        let sk_path = dir.join(LOCAL_SKILLS_FILE);

        let repo = GithubRepoLink {
            id: "neo-repo".to_string(),
            url: "https://github.com/ejcrai/neo".to_string(),
            branch: Some("main".to_string()),
            local_path: Some(r"C:\projects\neo".to_string()),
        };
        save_github_repo_at(&gh_path, repo).unwrap();
        assert_eq!(list_github_repos_at(&gh_path).unwrap().len(), 1);
        assert_eq!(delete_github_repo_at(&gh_path, "neo-repo").unwrap(), true);
        assert!(list_github_repos_at(&gh_path).unwrap().is_empty());

        let skill = LocalSkill {
            id: "blender-rig".to_string(),
            name: "Blender Rigging".to_string(),
            path: r"C:\skills\blender-rig\SKILL.md".to_string(),
            description: Some("Auto rig helper".to_string()),
        };
        save_local_skill_at(&sk_path, skill).unwrap();
        assert_eq!(list_local_skills_at(&sk_path).unwrap().len(), 1);
        assert_eq!(delete_local_skill_at(&sk_path, "blender-rig").unwrap(), true);
        assert!(list_local_skills_at(&sk_path).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_updater_info_status_event_and_timeout_contract() {
        assert_eq!(APP_UPDATE_CHECK_TIMEOUT_MS, 4500);
        let info = build_app_update_info(
            "desktop",
            true,
            Some("10.8.0".to_string()),
            Some("Fixes".to_string()),
            Some("2026-12-06T00:00:00Z".to_string()),
        );
        assert_eq!(info.current_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(info.channel.as_deref(), Some("desktop"));
        assert_eq!(info.available, Some(true));
        assert_eq!(info.latest_version.as_deref(), Some("10.8.0"));

        let ev = UpdateStatusEvent {
            phase: "downloading".to_string(),
            version: Some("10.8.0".to_string()),
            progress: compute_download_progress(50, Some(200)),
            message: None,
        };
        let ev_json = serde_json::to_value(&ev).unwrap();
        assert_eq!(ev_json.get("phase").and_then(|v| v.as_str()), Some("downloading"));
        assert_eq!(ev_json.get("progress").and_then(|v| v.as_f64()), Some(25.0));

        let rt = tokio::runtime::Runtime::new().unwrap();
        let timed_out = rt.block_on(async {
            tokio::time::timeout(
                Duration::from_millis(25),
                tokio::time::sleep(Duration::from_secs(5)),
            )
            .await
            .is_err()
        });
        assert!(timed_out);
    }

    #[test]
    fn test_probe_local_tools_catalog_has_hyperframes_capcut_blender() {
        let catalog = collect_local_tools_catalog_sync();
        let ids: Vec<&str> = catalog.iter().map(|t| t.id.as_str()).collect();
        for required in [
            "hyperframes",
            "capcut",
            "blender",
            "wireflow_mcp",
            "ffmpeg",
            "davinci_resolve",
            "obs",
            "godot",
            "unity",
            "unreal",
            "gimp",
            "inkscape",
            "audacity",
            "imagemagick",
            "yt_dlp",
            "playwright",
            "ollama",
            "lmstudio",
            "comfyui",
        ] {
            assert!(ids.contains(&required), "Tool catalog missing {}", required);
        }
        let hf = catalog.iter().find(|t| t.id == "hyperframes").unwrap();
        assert_eq!(hf.name, "Hyperframes");
        assert!(!hf.replaces_cloud.is_empty());
        let cc = catalog.iter().find(|t| t.id == "capcut").unwrap();
        assert_eq!(cc.name, "CapCut");
        assert!(!cc.replaces_cloud.is_empty());
        let bl = catalog.iter().find(|t| t.id == "blender").unwrap();
        assert_eq!(bl.name, "Blender");
        assert!(!bl.replaces_cloud.is_empty());
    }
}

#[cfg(test)]
mod f28_handoff_tests {
    use super::*;

    #[test]
    fn callback_address_never_carries_a_token() {
        let code = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcd".to_string();
        let (payload, url) = build_oauth_result_payload("neo", "chal", Some(code.clone()), Some("music".into()), Some("/app/studio".into()), None, None);
        assert!(url.starts_with("neo://auth/callback?code="));
        assert!(!url.contains("token"));
        assert_eq!(payload.get("ok").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(payload.get("code").and_then(|v| v.as_str()), Some(code.as_str()));
        assert!(payload.get("access_token").is_none() && payload.get("refresh_token").is_none());
    }

    #[test]
    fn only_well_formed_codes_and_states() {
        assert!(valid_handoff_code("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcd"));
        assert!(!valid_handoff_code("short"));
        assert!(!valid_handoff_code("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig-with.dots-and-more-chars"));
        assert!(valid_oauth_state("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
        assert!(!valid_oauth_state("bad state!"));
        let (payload, url) = build_oauth_result_payload("neo", "st", None, None, None, Some("update_app".into()), None);
        assert_eq!(payload.get("ok").and_then(|v| v.as_bool()), Some(false));
        assert!(url.contains("error=update_app"));
    }
}
