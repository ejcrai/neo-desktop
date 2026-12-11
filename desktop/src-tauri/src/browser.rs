//! NEO Browser (Etapa 4, 26-nov-2026): pestañas web nativas dentro de la ventana de NEO.
//!
//! - Multi-webview de Tauri v2 (`Window::add_child`), nunca un iframe: cada pestaña es un WebView real del sistema.
//! - Perfil aislado por proyecto (`data_directory`): cada proyecto guarda sus propias cookies; el almacenamiento del perfil lo
//!   protege el sistema operativo (DPAPI en Windows, Keychain en macOS). NEO nunca lee ni escribe lo que la persona teclea.
//! - Las páginas externas no reciben IPC de NEO: ninguna capacidad las incluye.
//! - «Ver pestaña(s) en vivo / Ocultar», «Tomar el control» (la persona maneja; sus pedidos «Hacer» de NEO Browser quedan en espera) y «Revocar sesión»
//!   (borra los datos de navegación de las pestañas abiertas y aparta el perfil, sin borrarlo).

use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use tauri::{AppHandle, LogicalPosition, LogicalSize, Manager, State, Url, WebviewBuilder, WebviewUrl};

pub const PROFILE_FULL: &str = "full";
pub const PROFILE_BROWSER: &str = "browser";

#[derive(Clone, Debug)]
pub struct TabInfo {
    pub label: String,
    pub project_id: String,
    pub url: String,
    pub takeover: bool,
    pub shown: bool,
}

pub struct BrowserTabs {
    pub tabs: Mutex<HashMap<String, TabInfo>>,
    pub visible: AtomicBool,
    pub seq: AtomicUsize,
}

impl Default for BrowserTabs {
    fn default() -> Self {
        Self { tabs: Mutex::new(HashMap::new()), visible: AtomicBool::new(true), seq: AtomicUsize::new(0) }
    }
}

/// Perfil de la app: compilado (`NEO_APP_PROFILE=browser cargo build`) o, si no, el del entorno al abrirla.
pub fn app_profile_value() -> String {
    let raw = option_env!("NEO_APP_PROFILE").map(|s| s.to_string()).or_else(|| std::env::var("NEO_APP_PROFILE").ok()).unwrap_or_default();
    if raw.trim().eq_ignore_ascii_case(PROFILE_BROWSER) { PROFILE_BROWSER.to_string() } else { PROFILE_FULL.to_string() }
}

pub fn safe_segment(raw: &str) -> String {
    let s: String = raw.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).take(80).collect();
    let s = s.trim_matches('_').to_string();
    if s.is_empty() { "_cuenta".to_string() } else { s }
}

/// FNV-1a de 64 bits: estable entre versiones (la carpeta de un proyecto no cambia al actualizar la app).
fn fnv64(raw: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in raw.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Carpeta del perfil de un proyecto: legible y sin colisiones («a.b» y «a_b» son proyectos distintos, con cookies distintas).
pub fn profile_segment(project_id: &str) -> String {
    format!("{}-{:08x}", safe_segment(project_id), fnv64(project_id) as u32)
}

/// Solo las pestañas que abrió el Navegador NEO; nunca la ventana principal.
fn own_tab(state: &BrowserTabs, label: &str) -> Result<(), String> {
    if !label.starts_with("web-") || !state.tabs.lock().map_err(|e| e.to_string())?.contains_key(label) {
        return Err("Pestaña no encontrada".to_string());
    }
    Ok(())
}

/// Una pestaña solo navega a páginas http(s) públicas; nunca a la propia app ni a direcciones locales.
pub fn navigation_allowed(u: &Url) -> bool {
    if !matches!(u.scheme(), "http" | "https") {
        return false;
    }
    // Solo el binario de PRUEBAS se compila con NEO_BROWSER_TEST_FIXTURES=1: abre páginas de prueba servidas en 127.0.0.1.
    // Un binario de publicación nunca lo lleva (se compila sin esa variable) y rechaza toda dirección local.
    if option_env!("NEO_BROWSER_TEST_FIXTURES") == Some("1") && u.host_str() == Some("127.0.0.1") && u.port().map(|p| p >= 1024).unwrap_or(false) {
        return true;
    }
    match u.host_str() {
        Some(h) => {
            let h = h.to_ascii_lowercase();
            !(h == "localhost" || h.ends_with(".localhost") || h == "127.0.0.1" || h == "[::1]" || h == "0.0.0.0")
        }
        None => false,
    }
}

/// Solo http(s); nada de file:, javascript:, data: ni direcciones de la propia app.
pub fn validate_url(raw: &str) -> Result<Url, String> {
    let u = Url::parse(raw.trim()).map_err(|_| "Dirección no válida".to_string())?;
    match u.scheme() {
        "http" | "https" => {}
        _ => return Err("Solo se abren páginas http o https".to_string()),
    }
    if !navigation_allowed(&u) {
        return Err("Dirección no permitida".to_string());
    }
    Ok(u)
}

fn profiles_root(app: &AppHandle) -> Result<PathBuf, String> {
    let base = app.path().app_local_data_dir().map_err(|e| e.to_string())?;
    Ok(base.join("browser_profiles"))
}

pub fn profile_dir_for(root: &PathBuf, project_id: &str) -> PathBuf {
    root.join(profile_segment(project_id))
}

fn tab_json(t: &TabInfo) -> Value {
    json!({"label": t.label, "project_id": t.project_id, "url": t.url, "takeover": t.takeover, "shown": t.shown})
}

#[tauri::command]
pub fn app_profile() -> String {
    app_profile_value()
}

// async: en Windows, crear un WebView desde un comando síncrono (hilo principal) se bloquea
#[tauri::command]
pub async fn browser_tab_open(app: AppHandle, state: State<'_, BrowserTabs>, project_id: String, url: String, x: f64, y: f64, width: f64, height: f64) -> Result<Value, String> {
    let u = validate_url(&url)?;
    let window = app.get_window("main").ok_or("No está la ventana principal")?;
    let n = state.seq.fetch_add(1, Ordering::SeqCst) + 1;
    let label = format!("web-{}-{}", safe_segment(&project_id), n);
    let dir = profile_dir_for(&profiles_root(&app)?, &project_id);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let _ = std::fs::write(dir.join(".neo_project"), project_id.as_bytes());   // para listar y revocar lo local aunque no haya sesión en la nube
    let builder = WebviewBuilder::new(&label, WebviewUrl::External(u.clone()))
        .data_directory(dir)
        .on_navigation(|next| navigation_allowed(next));          // nunca a la app ni a direcciones locales
    let wv = window
        .add_child(builder, LogicalPosition::new(x, y), LogicalSize::new(width.max(120.0), height.max(120.0)))
        .map_err(|e| e.to_string())?;
    if !state.visible.load(Ordering::SeqCst) {
        let _ = wv.hide();
    }
    // las demás pestañas (de otros proyectos) se ocultan: en pantalla solo queda la del proyecto que se está viendo
    {
        let mut tabs = state.tabs.lock().map_err(|e| e.to_string())?;
        for t in tabs.values_mut().filter(|t| t.project_id != project_id) {
            if let Some(o) = app.get_webview(&t.label) {
                let _ = o.hide();
            }
            t.shown = false;
        }
    }
    let shown = state.visible.load(Ordering::SeqCst);
    let info = TabInfo { label: label.clone(), project_id, url: u.to_string(), takeover: false, shown };
    let out = tab_json(&info);
    state.tabs.lock().map_err(|e| e.to_string())?.insert(label, info);
    Ok(out)
}

#[tauri::command]
pub fn browser_tab_bounds(app: AppHandle, state: State<'_, BrowserTabs>, label: String, x: f64, y: f64, width: f64, height: f64) -> Result<bool, String> {
    own_tab(&state, &label)?;
    let wv = app.get_webview(&label).ok_or("Pestaña no encontrada")?;
    wv.set_position(LogicalPosition::new(x, y)).map_err(|e| e.to_string())?;
    wv.set_size(LogicalSize::new(width.max(120.0), height.max(120.0))).map_err(|e| e.to_string())?;
    Ok(true)
}

/// «Ver pestaña(s) en vivo» / «Ocultar»: solo se ven las pestañas del proyecto abierto (project_id); las de cualquier otro
/// proyecto quedan siempre ocultas. Sin project_id, todas se ocultan. El trabajo sigue aunque estén ocultas.
#[tauri::command]
pub fn browser_tabs_visible(app: AppHandle, state: State<'_, BrowserTabs>, visible: bool, project_id: Option<String>) -> Result<bool, String> {
    state.visible.store(visible, Ordering::SeqCst);
    let mut tabs = state.tabs.lock().map_err(|e| e.to_string())?;
    for t in tabs.values_mut() {
        let show = visible && project_id.as_deref() == Some(t.project_id.as_str());
        if let Some(wv) = app.get_webview(&t.label) {
            let _ = if show { wv.show() } else { wv.hide() };
        }
        t.shown = show;
    }
    Ok(visible)
}

/// Perfiles locales de este equipo (uno por proyecto), para «Sesiones web activas» aunque el inicio de sesión se hiciera a mano.
#[tauri::command]
pub fn browser_profiles_list(app: AppHandle) -> Result<Value, String> {
    let root = profiles_root(&app)?;
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&root) {
        for e in rd.flatten() {
            let p = e.path();
            if let Ok(pid) = std::fs::read_to_string(p.join(".neo_project")) {
                out.push(json!({"project_id": pid, "folder": p.file_name().map(|n| n.to_string_lossy().to_string())}));
            }
        }
    }
    Ok(json!({"profiles": out}))
}

/// «Tomar el control»: la persona maneja la pestaña; el agente queda en espera hasta que la suelte.
#[tauri::command]
pub fn browser_tab_takeover(app: AppHandle, state: State<'_, BrowserTabs>, label: String, on: bool) -> Result<Value, String> {
    own_tab(&state, &label)?;
    let mut tabs = state.tabs.lock().map_err(|e| e.to_string())?;
    let t = tabs.get_mut(&label).ok_or("Pestaña no encontrada")?;
    t.takeover = on;
    if on && t.shown {                                                   // respeta «Ocultar»: solo enfoca una pestaña que está a la vista
        if let Some(wv) = app.get_webview(&label) {
            let _ = wv.set_focus();
        }
    }
    Ok(tab_json(t))
}

#[tauri::command]
pub fn browser_tab_close(app: AppHandle, state: State<'_, BrowserTabs>, label: String) -> Result<bool, String> {
    own_tab(&state, &label)?;
    if let Some(wv) = app.get_webview(&label) {
        wv.close().map_err(|e| e.to_string())?;
    }
    state.tabs.lock().map_err(|e| e.to_string())?.remove(&label);
    Ok(true)
}

/// Si un ejecutor local fuera a usar la pestaña, primero pregunta aquí: no, mientras la persona la maneja (hoy los pasos de NEO corren en la nube).
#[tauri::command]
pub fn browser_tab_agent_may_act(state: State<'_, BrowserTabs>, label: String) -> Result<bool, String> {
    own_tab(&state, &label)?;
    Ok(!state.tabs.lock().map_err(|e| e.to_string())?.get(&label).map(|t| t.takeover).unwrap_or(true))
}

#[tauri::command]
pub fn browser_tabs_list(state: State<'_, BrowserTabs>) -> Result<Value, String> {
    let tabs = state.tabs.lock().map_err(|e| e.to_string())?;
    Ok(json!({"visible": state.visible.load(Ordering::SeqCst), "tabs": tabs.values().map(tab_json).collect::<Vec<_>>()}))
}

/// «Revocar sesión» de un proyecto: cierra sus pestañas tras borrar sus datos de navegación y aparta el perfil (no se borra).
#[tauri::command]
pub async fn browser_revoke_project(app: AppHandle, state: State<'_, BrowserTabs>, project_id: String) -> Result<Value, String> {
    let mine: Vec<String> = {
        let mut tabs = state.tabs.lock().map_err(|e| e.to_string())?;
        let mine: Vec<String> = tabs.values().filter(|t| t.project_id == project_id).map(|t| t.label.clone()).collect();
        for l in &mine {
            tabs.remove(l);
        }
        mine
    };
    for l in &mine {
        if let Some(wv) = app.get_webview(l) {
            let _ = wv.clear_all_browsing_data();
            let _ = wv.close();
        }
    }
    let root = profiles_root(&app)?;
    let dir = profile_dir_for(&root, &project_id);
    let mut moved = Value::Null;
    let mut pending = false;
    if dir.exists() {
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let dest = root.join("_revocados").join(format!("{}_{}", profile_segment(&project_id), stamp));
        std::fs::create_dir_all(dest.parent().unwrap()).map_err(|e| e.to_string())?;
        // el proceso del WebView suelta sus archivos unos instantes después de cerrarse: se reintenta
        let mut ok = false;
        for _ in 0..20 {
            if std::fs::rename(&dir, &dest).is_ok() {
                ok = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        }
        if ok {
            moved = json!(dest.to_string_lossy());
        } else {
            // sus cookies ya se borraron; el perfil se aparta al próximo arranque
            let _ = std::fs::write(dir.join(".revocar_al_iniciar"), b"1");
            pending = true;
        }
    }
    Ok(json!({"revoked": true, "closed_tabs": mine.len(), "profile_moved_to": moved, "move_pending": pending}))
}

/// Al arrancar: aparta los perfiles marcados para revocar que el sistema aún tenía abiertos.
pub fn sweep_pending_revocations(app: &AppHandle) {
    if let Ok(root) = profiles_root(app) {
        if let Ok(rd) = std::fs::read_dir(&root) {
            for e in rd.flatten() {
                let p = e.path();
                if p.join(".revocar_al_iniciar").exists() {
                    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                    let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                    let dest = root.join("_revocados").join(format!("{}_{}", name, stamp));
                    let _ = std::fs::create_dir_all(root.join("_revocados"));
                    let _ = std::fs::rename(&p, &dest);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_url_only_http() {
        assert!(validate_url("https://example.com/a").is_ok());
        assert!(validate_url("http://example.com").is_ok());
        assert!(validate_url("file:///C:/Windows/win.ini").is_err());
        assert!(validate_url("javascript:alert(1)").is_err());
        assert!(validate_url("data:text/html,hi").is_err());
        assert!(validate_url("http://tauri.localhost/app").is_err());
        assert!(validate_url("no es una url").is_err());
    }

    #[test]
    fn test_profile_isolated_per_project() {
        let root = PathBuf::from("perfiles");
        let a = profile_dir_for(&root, "proj-a");
        let b = profile_dir_for(&root, "proj-b");
        assert_ne!(a, b);
        let evil = profile_dir_for(&root, "../../Windows");
        assert!(evil.starts_with(&root));
        assert!(!evil.to_string_lossy().contains(".."));
        assert_eq!(safe_segment(""), "_cuenta");
        assert_ne!(profile_dir_for(&root, "a.b"), profile_dir_for(&root, "a_b"));      // sin colisiones
        assert_eq!(profile_dir_for(&root, "proj-a"), profile_dir_for(&root, "proj-a"));  // estable
    }

    #[test]
    fn test_navigation_allowed() {
        assert!(navigation_allowed(&Url::parse("https://example.com").unwrap()));
        assert!(!navigation_allowed(&Url::parse("http://tauri.localhost/app").unwrap()));
        assert!(!navigation_allowed(&Url::parse("http://localhost:3000").unwrap()));
        assert!(!navigation_allowed(&Url::parse("http://127.0.0.1:8080").unwrap()));
        assert!(!navigation_allowed(&Url::parse("file:///C:/x").unwrap()));
    }

    #[test]
    fn test_profile_value() {
        let v = app_profile_value();
        assert!(v == PROFILE_FULL || v == PROFILE_BROWSER);
    }
}
