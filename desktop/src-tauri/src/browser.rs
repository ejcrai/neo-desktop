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
    /// F17 · el puerto de depuración (CDP) del perfil de cada proyecto, solo en 127.0.0.1 y solo mientras la app está abierta:
    /// por él los agentes de Mi PC manejan las pestañas de ESE proyecto con agent-browser (y nada más: otro perfil, otro puerto).
    pub ports: Mutex<HashMap<String, u16>>,
}

impl Default for BrowserTabs {
    fn default() -> Self {
        Self { tabs: Mutex::new(HashMap::new()), visible: AtomicBool::new(true), seq: AtomicUsize::new(0), ports: Mutex::new(HashMap::new()) }
    }
}

/// F17 · un puerto libre de 127.0.0.1 para el perfil del proyecto; el mismo durante toda la vida de la app (WebView2 fija las
/// opciones de un perfil al abrir su primera pestaña).
fn cdp_port_for(state: &BrowserTabs, project_id: &str) -> Result<u16, String> {
    let mut ports = state.ports.lock().map_err(|e| e.to_string())?;
    if let Some(p) = ports.get(project_id) {
        return Ok(*p);
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map_err(|e| e.to_string())?.port();
    ports.insert(project_id.to_string(), port);
    Ok(port)
}

/// F17 · los argumentos del navegador de un perfil de proyecto: los de siempre de wry más el puerto de depuración local.
pub fn browser_args(port: u16) -> String {
    format!("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --remote-debugging-port={} --remote-debugging-address=127.0.0.1", port)
}

/// F17 · la pestaña del proyecto que maneja el agente (la más reciente) y su puerto. Nunca mientras la persona tiene el control.
pub fn agent_tab(state: &BrowserTabs, project_id: &str) -> Result<(String, u16), String> {
    let tabs = state.tabs.lock().map_err(|e| e.to_string())?;
    let mut mine: Vec<&TabInfo> = tabs.values().filter(|t| t.project_id == project_id).collect();
    mine.sort_by_key(|t| t.label.rsplit('-').next().and_then(|n| n.parse::<usize>().ok()).unwrap_or(0));
    let t = mine.last().ok_or("There is no tab of this project open in NEO Browser: open one (Browser → New tab) and try again")?;
    // 21-dic (review, point c; tried with two tabs of one profile): agent-browser drives the profile's FIRST page, not the newest one,
    // so a takeover of ANY tab of this project makes the agents wait (before, only the newest tab was looked at)
    if mine.iter().any(|x| x.takeover) {
        return Err("The person is driving a tab of this project («Take control»): NEO waits until they release it".to_string());
    }
    let port = state.ports.lock().map_err(|e| e.to_string())?.get(project_id).copied()
        .ok_or("This project's tab was opened without the agents' port: close it and open it again")?;
    Ok((t.label.clone(), port))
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

/// 21-dic (revisión de ChatGPT, hallazgo 5) · si una dirección IP es de la internet pública. Nunca: loopback, privadas, link-local,
/// CGNAT, ULA, multicast, reservadas, documentación, «este host», y las IPv6 que llevan dentro una IPv4 (mapeadas, compatibles, NAT64,
/// 6to4) cuando esa IPv4 no es pública. Teredo y site-local tampoco.
pub fn ip_public(ip: std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv4Addr};
    fn v4(a: Ipv4Addr) -> bool {
        let o = a.octets();
        !(o[0] == 0                                         // «este host» 0.0.0.0/8
            || o[0] == 10
            || o[0] == 127
            || (o[0] == 100 && (64..128).contains(&o[1]))    // CGNAT 100.64/10
            || (o[0] == 169 && o[1] == 254)
            || (o[0] == 172 && (16..32).contains(&o[1]))
            || (o[0] == 192 && o[1] == 168)
            || (o[0] == 192 && o[1] == 0 && o[2] == 0)      // IETF 192.0.0/24
            || (o[0] == 192 && o[1] == 0 && o[2] == 2)      // documentación
            || (o[0] == 198 && (o[1] == 18 || o[1] == 19))  // pruebas de rendimiento 198.18/15
            || (o[0] == 198 && o[1] == 51 && o[2] == 100)
            || (o[0] == 203 && o[1] == 0 && o[2] == 113)
            || o[0] >= 224)                                  // multicast 224/4, reservadas 240/4 y difusión
    }
    match ip {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => {
            let s = a.segments();
            if let Some(m) = a.to_ipv4_mapped() {
                return v4(m);
            }
            if s[..6] == [0, 0, 0, 0, 0, 0] {               // ::, ::1 y las «compatibles con IPv4» (obsoletas): nunca
                return false;
            }
            let inner = |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
            if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {   // NAT64 64:ff9b::/96
                return v4(inner(s[6], s[7]));
            }
            if s[0] == 0x2002 {                              // 6to4: la IPv4 va en los bits 16–47
                return v4(inner(s[1], s[2]));
            }
            !((s[0] & 0xfe00) == 0xfc00                      // ULA fc00::/7
                || (s[0] & 0xffc0) == 0xfe80                 // link-local fe80::/10
                || (s[0] & 0xffc0) == 0xfec0                 // site-local (obsoleta)
                || (s[0] & 0xff00) == 0xff00                 // multicast
                || (s[0] == 0x2001 && s[1] == 0x0db8)        // documentación
                || (s[0] == 0x2001 && s[1] == 0)             // Teredo
                || s[0] == 0x0100 && s[1..4] == [0, 0, 0])   // descarte 100::/64
        }
    }
}

/// Resuelve un nombre como lo haría el navegador (el sistema), con un tope de 2 s: si tarda más, no se navega.
pub fn resolve_system(host: &str, port: u16) -> Result<Vec<std::net::IpAddr>, String> {
    use std::net::ToSocketAddrs;
    let (tx, rx) = std::sync::mpsc::channel();
    let target = format!("{}:{}", host, port);
    std::thread::spawn(move || {
        let _ = tx.send(target.to_socket_addrs().map(|it| it.map(|a| a.ip()).collect::<Vec<_>>()).map_err(|e| e.to_string()));
    });
    rx.recv_timeout(std::time::Duration::from_secs(2)).map_err(|_| "no se pudo resolver a tiempo".to_string())?
}

/// Una pestaña solo navega a páginas http(s) públicas: el nombre se resuelve y TODAS sus direcciones deben ser públicas (una sola privada
/// basta para rechazar). Se aplica a cada navegación, también a cada redirección (WebView2 NavigationStarting, vía `on_navigation`).
pub fn navigation_allowed_with(u: &Url, resolve: &dyn Fn(&str, u16) -> Result<Vec<std::net::IpAddr>, String>) -> bool {
    if !matches!(u.scheme(), "http" | "https") {
        return false;
    }
    // Solo el binario de PRUEBAS se compila con NEO_BROWSER_TEST_FIXTURES=1: abre páginas de prueba servidas en 127.0.0.1.
    // Un binario de publicación nunca lo lleva (se compila sin esa variable) y rechaza toda dirección local.
    if option_env!("NEO_BROWSER_TEST_FIXTURES") == Some("1") && u.host_str() == Some("127.0.0.1") && u.port().map(|p| p >= 1024).unwrap_or(false) {
        return true;
    }
    let port = u.port_or_known_default().unwrap_or(80);
    let Some(host) = u.host_str() else { return false };
    // the URL parser already wrote any IPv4 form (127.1, 0x7f000001, 2130706433) as a.b.c.d, and IPv6 in brackets
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return v6.parse::<std::net::Ipv6Addr>().map(|a| ip_public(std::net::IpAddr::V6(a))).unwrap_or(false);
    }
    if let Ok(a) = host.parse::<std::net::Ipv4Addr>() {
        return ip_public(std::net::IpAddr::V4(a));
    }
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") || h.ends_with(".internal") || h.ends_with(".lan")
        || h.ends_with(".home.arpa") || !h.contains('.') {
        return false;
    }
    match resolve(&h, port) {
        Ok(ips) => !ips.is_empty() && ips.into_iter().all(ip_public),
        Err(_) => false,
    }
}

/// 21-dic · lo que puede cargar una pestaña además de su página: iframes, imágenes, scripts, fetch, WebSocket… Con red (http, https, ws,
/// wss) solo hacia direcciones públicas, con la misma regla que la navegación; data:, blob: y about: no salen a la red. Nada más.
pub fn resource_allowed_with(raw: &str, resolve: &dyn Fn(&str, u16) -> Result<Vec<std::net::IpAddr>, String>) -> bool {
    let Ok(mut u) = Url::parse(raw) else { return false };
    match u.scheme() {
        "data" | "blob" | "about" => true,
        "http" | "https" => navigation_allowed_with(&u, resolve),
        "ws" | "wss" => {
            let web = if u.scheme() == "wss" { "https" } else { "http" };
            u.set_scheme(web).is_ok() && navigation_allowed_with(&u, resolve)
        }
        _ => false,
    }
}

/// La resolución del sistema con memoria corta (60 s por nombre): una página con muchos recursos no pregunta al DNS por cada uno.
pub fn resolve_cached(host: &str, port: u16) -> Result<Vec<std::net::IpAddr>, String> {
    use std::collections::HashMap;
    use std::time::{Duration, Instant};
    static CACHE: Mutex<Option<HashMap<String, (Instant, Result<Vec<std::net::IpAddr>, String>)>>> = Mutex::new(None);
    if let Ok(mut g) = CACHE.lock() {
        if let Some((t, r)) = g.get_or_insert_with(HashMap::new).get(host) {
            if t.elapsed() < Duration::from_secs(60) {
                return r.clone();
            }
        }
    }
    let r = resolve_system(host, port);
    if let Ok(mut g) = CACHE.lock() {
        let m = g.get_or_insert_with(HashMap::new);
        if m.len() > 2000 {
            m.clear();
        }
        m.insert(host.to_string(), (Instant::now(), r.clone()));
    }
    r
}

/// 21-dic (prueba real) · WebView2 does not pass WebSockets through WebResourceRequested, and CDP Network.setBlockedURLs does not stop
/// them either (both tried on a real WebView2: the socket reached the listener). NEO's script runs first in every page and frame of the
/// tab and refuses a WebSocket to this computer or the local network: an IP or a local name there, a public name by asking NEO, which
/// resolves it like any request (`ws_check_host`). Workers start with the same script; service workers are not registered.
pub const WS_GUARD: &str = include_str!("ws_guard.js");

/// The address the WebSocket guard asks about (`https://neo-guard.invalid/ws?host=NAME`): the name, or "" when it is not a plain host
/// name. None for any other request.
pub fn ws_check_host(uri: &str) -> Option<String> {
    uri.strip_prefix("https://neo-guard.invalid/ws?host=")?;
    let host = Url::parse(uri).ok().and_then(|u| u.query_pairs().find(|(k, _)| k == "host").map(|(_, v)| v.to_string())).unwrap_or_default();
    let plain = !host.is_empty() && host.len() <= 253 && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    Some(if plain { host.to_ascii_lowercase() } else { String::new() })
}

/// WebView2: cada petición de la pestaña (todas sus fuentes: la página, sus iframes y sus workers) pasa por `allow`; la que no pasa recibe
/// un 403 de NEO y nunca sale de la PC. Público para la prueba en ejecución (examples/filtro_red.rs).
#[cfg(windows)]
pub fn install_request_guard(controller: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Controller,
                             env: webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Environment,
                             allow: Box<dyn Fn(&str) -> bool>,
                             ready: Box<dyn FnOnce(windows::core::Result<()>)>) -> windows::core::Result<()> {
    use webview2_com::Microsoft::Web::WebView2::Win32::*;
    use windows::core::{Interface, HSTRING, PWSTR};
    unsafe {
        let core = controller.CoreWebView2()?;
        let all = HSTRING::from("*");
        match core.cast::<ICoreWebView2_22>() {
            Ok(c22) => c22.AddWebResourceRequestedFilterWithRequestSourceKinds(&all, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
                                                                                 COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL)?,
            Err(_) => core.AddWebResourceRequestedFilter(&all, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)?,
        }
        let mut token = Default::default();
        core.add_WebResourceRequested(&webview2_com::WebResourceRequestedEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            let mut uri = PWSTR::null();
            args.Request()?.Uri(&mut uri)?;
            let uri = webview2_com::take_pwstr(uri);
            // the tab's WebSocket guard asks about a public name: NEO answers it here, as it judges any request; it never leaves
            if let Some(host) = ws_check_host(&uri) {
                let ok = !host.is_empty() && allow(&format!("http://{host}/"));
                let ans = env.CreateWebResourceResponse(None, if ok { 204 } else { 403 }, &HSTRING::from(if ok { "No Content" } else { "Forbidden" }),
                                                        &HSTRING::from("Access-Control-Allow-Origin: *\r\nCache-Control: no-store"))?;
                args.SetResponse(&ans)?;
                return Ok(());
            }
            if !allow(&uri) {
                let no = env.CreateWebResourceResponse(None, 403, &HSTRING::from("Forbidden"), &HSTRING::from("Content-Type: text/plain"))?;
                args.SetResponse(&no)?;
            }
            Ok(())
        })), &mut token)?;
        // the tab only navigates once the WebSocket guard is in place
        core.AddScriptToExecuteOnDocumentCreated(&HSTRING::from(WS_GUARD),
            &webview2_com::AddScriptToExecuteOnDocumentCreatedCompletedHandler::create(Box::new(move |r, _id| {
                ready(r);
                Ok(())
            })))?;
    }
    Ok(())
}

#[cfg(windows)]
fn guard_requests(wv: &tauri::Webview) -> Result<(), String> {
    let (tx, rx) = std::sync::mpsc::channel::<Result<(), String>>();
    wv.with_webview(move |pw| {
        let done = tx.clone();
        let r = install_request_guard(pw.controller(), pw.environment(), Box::new(|u| resource_allowed_with(u, &resolve_cached)),
                                      Box::new(move |r| { let _ = done.send(r.map_err(|e| e.to_string())); }));
        if let Err(e) = r { let _ = tx.send(Err(e.to_string())); }
    }).map_err(|e| e.to_string())?;
    rx.recv_timeout(std::time::Duration::from_secs(10)).map_err(|_| "NEO could not set the tab's network filter in time".to_string())?
}

pub fn navigation_allowed(u: &Url) -> bool {
    navigation_allowed_with(u, &resolve_system)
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
    // 21-dic: la pestaña nace en blanco; su filtro de red se pone ANTES de cargar la página, así ningún recurso de la primera carga se escapa
    let blank = Url::parse("about:blank").map_err(|e| e.to_string())?;
    let builder = WebviewBuilder::new(&label, WebviewUrl::External(blank))
        .data_directory(dir)
        .on_navigation(|next| next.as_str() == "about:blank" || navigation_allowed(next));   // nunca a la app ni a direcciones locales
    #[cfg(windows)]
    let builder = {
        // F17 · WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS (el inspector de pruebas) manda sobre los argumentos de cada pestaña: se quita
        // del proceso antes de crearlas, para que cada perfil de proyecto tenga SU puerto. La ventana principal ya arrancó con él.
        if std::env::var_os("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS").is_some() {
            #[allow(unused_unsafe)]
            unsafe { std::env::remove_var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS") };
        }
        builder.additional_browser_args(&browser_args(cdp_port_for(&state, &project_id)?))   // F17: los agentes de Mi PC
    };
    let wv = window
        .add_child(builder, LogicalPosition::new(x, y), LogicalSize::new(width.max(120.0), height.max(120.0)))
        .map_err(|e| e.to_string())?;
    #[cfg(windows)]
    if let Err(e) = guard_requests(&wv) {
        let _ = wv.close();                                   // sin filtro no hay pestaña
        return Err(e);
    }
    wv.navigate(u.clone()).map_err(|e| e.to_string())?;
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

/// F17 · «Hacer» en Mi PC sin pestaña abierta: el agente abre una del proyecto, oculta (la persona la ve en Browser y puede mostrarla
/// o tomar el control). Siempre con el perfil y el puerto de ese proyecto.
pub async fn agent_open_tab(app: &AppHandle, project_id: &str, url: &str) -> Result<String, String> {
    let state = app.state::<BrowserTabs>();
    let v = browser_tab_open(app.clone(), state.clone(), project_id.to_string(), url.to_string(), 0.0, 0.0, 1280.0, 800.0).await?;
    let label = v.get("label").and_then(|l| l.as_str()).unwrap_or_default().to_string();
    if let Some(wv) = app.get_webview(&label) {
        let _ = wv.hide();
    }
    if let Some(t) = state.tabs.lock().map_err(|e| e.to_string())?.get_mut(&label) {
        t.shown = false;
    }
    Ok(label)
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
    fn test_a_takeover_of_any_tab_of_the_project_makes_the_agents_wait() {
        let st = BrowserTabs::default();
        let tab = |label: &str, project: &str, takeover: bool| TabInfo { label: label.into(), project_id: project.into(), url: String::new(), takeover, shown: true };
        {
            let mut t = st.tabs.lock().unwrap();
            t.insert("web-p1-1".into(), tab("web-p1-1", "p1", true));          // the person drives the older tab
            t.insert("web-p1-2".into(), tab("web-p1-2", "p1", false));
            t.insert("web-p2-3".into(), tab("web-p2-3", "p2", false));
        }
        st.ports.lock().unwrap().extend([("p1".to_string(), 41001u16), ("p2".to_string(), 41002u16)]);
        assert!(agent_tab(&st, "p1").unwrap_err().contains("Take control"));
        assert_eq!(agent_tab(&st, "p2").unwrap(), ("web-p2-3".to_string(), 41002));   // another project: its own port, untouched
        st.tabs.lock().unwrap().get_mut("web-p1-1").unwrap().takeover = false;
        assert_eq!(agent_tab(&st, "p1").unwrap(), ("web-p1-2".to_string(), 41001));
    }

    #[test]
    fn test_what_a_page_loads_follows_the_same_rule() {
        use std::net::IpAddr;
        let dns = |h: &str, _p: u16| -> Result<Vec<IpAddr>, String> {
            Ok(match h { "cdn.example" => vec!["93.184.216.34".parse().unwrap()], "casa.example" => vec!["192.168.0.20".parse().unwrap()], _ => return Err("x".into()) })
        };
        let ok = |u: &str| resource_allowed_with(u, &dns);
        assert!(ok("https://cdn.example/app.js"));
        assert!(ok("wss://cdn.example/socket"));
        assert!(ok("data:image/png;base64,AAAA"));
        assert!(ok("blob:https://cdn.example/1234"));
        for bad in ["http://192.168.1.1/admin", "https://casa.example/x.png", "ws://127.0.0.1:9333/devtools", "wss://[fd00::1]/s",
                    "http://169.254.169.254/latest", "file:///C:/Windows/win.ini", "ftp://cdn.example/a", "chrome://settings"] {
            assert!(!ok(bad), "{bad}");                     // an iframe, image, fetch or WebSocket to these never leaves the PC
        }
    }

    #[test]
    fn test_the_guard_asks_neo_only_about_plain_names() {
        assert_eq!(ws_check_host("https://neo-guard.invalid/ws?host=Chat.Example.com"), Some("chat.example.com".into()));
        assert_eq!(ws_check_host("https://neo-guard.invalid/ws?host=a%2Fb"), Some(String::new()));
        assert_eq!(ws_check_host("https://neo-guard.invalid/ws?host="), Some(String::new()));
        assert_eq!(ws_check_host("https://example.com/ws?host=x.com"), None);
        // the answer is the request filter's own rule: a name that resolves to a private address is a no
        let private = |_: &str, _: u16| -> Result<Vec<std::net::IpAddr>, String> { Ok(vec!["10.0.0.5".parse().unwrap()]) };
        assert!(!resource_allowed_with("http://rebind.example.com/", &private));
    }

    #[test]
    fn test_websockets_to_local_or_private_addresses_are_blocked() {
        // the guard script itself, run by Node (the same JavaScript the tab runs)
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let out = match std::process::Command::new("node").arg(dir.join("tests_js").join("ws_guard_test.js")).arg(dir.join("src").join("ws_guard.js")).output() {
            Ok(o) => o,
            Err(_) => { eprintln!("node not found: skipped"); return; }
        };
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(out.status.success() && text.contains("PASS"), "{text}{}", String::from_utf8_lossy(&out.stderr));
        assert!(WS_GUARD.contains("SecurityError"));
    }

    #[test]
    fn test_private_literal_addresses_are_refused() {
        // 21-dic (ChatGPT's review, finding 5): written before the fix; these all passed the old name list
        for bad in ["http://192.168.1.1/", "http://10.0.0.5/", "http://169.254.169.254/latest/meta-data", "http://100.64.0.1/",
                    "http://127.0.0.2/", "http://[fd00::1]/", "http://[fe80::1]/", "http://[::ffff:127.0.0.1]/", "http://[::ffff:192.168.0.1]/",
                    "http://224.0.0.1/", "http://0.0.0.1/", "http://172.16.3.4/", "http://[64:ff9b::a00:1]/", "http://[2002:c0a8:101::]/"] {
            assert!(!navigation_allowed(&Url::parse(bad).unwrap()), "{bad}");
        }
    }

    #[test]
    fn test_names_are_judged_by_the_address_they_resolve_to() {
        use std::net::IpAddr;
        let dns = |h: &str, _p: u16| -> Result<Vec<IpAddr>, String> {
            Ok(match h {
                "publica.example" => vec!["93.184.216.34".parse().unwrap()],
                "trampa.example" => vec!["192.168.1.10".parse().unwrap()],           // a public name that points inside the house
                "mitad.example" => vec!["93.184.216.34".parse().unwrap(), "10.1.2.3".parse().unwrap()],
                "v6.example" => vec!["2606:2800:220:1::1".parse().unwrap()],
                "meta.example" => vec!["169.254.169.254".parse().unwrap()],
                _ => return Err("NXDOMAIN".into()),
            })
        };
        let ok = |u: &str| navigation_allowed_with(&Url::parse(u).unwrap(), &dns);
        assert!(ok("https://publica.example/a"));
        assert!(ok("https://v6.example/"));
        assert!(!ok("https://trampa.example/"));
        assert!(!ok("https://mitad.example/"));
        assert!(!ok("http://meta.example/latest"));
        assert!(!ok("https://noexiste.example/"));
        assert!(!ok("http://router/"));                     // a bare name of the local network
        assert!(!ok("http://impresora.local/"));
        // a redirect is a new navigation: the same check runs on the new address
        assert!(ok("https://publica.example/salta") && !ok("http://trampa.example/destino"));
        assert!(ip_public("8.8.8.8".parse().unwrap()));
        assert!(!ip_public("100.127.255.254".parse().unwrap()));
        assert!(ip_public("100.128.0.1".parse().unwrap()));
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
