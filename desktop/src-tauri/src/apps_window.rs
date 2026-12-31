// Ola 2 (27-nov-2026) · «Abrir en su ventana»: una App NEO AI-Native en una ventana dedicada de escritorio.
// La página de la App (su cascarón + los datos de la versión actual) se escribe en la carpeta de caché de la app y se abre como
// archivo local en una ventana propia, dentro de un marco aislado con CSP sin red. La ventana no figura en las capacidades (solo
// "main") y solo puede navegar a su propio archivo: nada de la App sale hacia internet ni toca la cuenta.
use tauri::{AppHandle, Manager, Url, WebviewUrl, WebviewWindowBuilder};

fn safe_id(id: &str) -> Result<String, String> {
    if id.is_empty() || id.len() > 40 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err("App no válida".into());
    }
    Ok(id.to_string())
}

fn write_shell(app: &AppHandle, id: &str, html: &str) -> Result<std::path::PathBuf, String> {
    if html.len() > 5 * 1024 * 1024 {
        return Err("La App es demasiado grande para abrirla en su ventana".into());
    }
    let dir = app.path().app_cache_dir().map_err(|e| e.to_string())?.join("neo-apps");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let file = dir.join(format!("{}.html", id));
    // La App nunca corre como la página de la ventana: va dentro de un marco aislado (sandbox sin allow-same-origin, origen opaco)
    // en una página contenedora con CSP sin red. Así no alcanza los comandos de NEO ni puede enviar nada a internet.
    let esc = html.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;");
    let csp = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; frame-src about:; form-action 'none'";
    let shell = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"{}\"><title>App NEO</title>\
         <style>html,body{{margin:0;height:100%;background:#0d0a08}}iframe{{border:0;width:100%;height:100%}}</style></head>\
         <body><iframe sandbox=\"allow-scripts allow-forms\" referrerpolicy=\"no-referrer\" srcdoc=\"{}\"></iframe></body></html>",
        csp, esc
    );
    std::fs::write(&file, shell.as_bytes()).map_err(|e| e.to_string())?;
    Ok(file)
}

/// F18 · a panel (or an App) already open in its own window takes its new page: the file is written again and the window reloads it.
/// Without that window open, nothing is opened (returns false).
#[tauri::command]
pub async fn app_window_refresh(app: AppHandle, app_id: String, html: String) -> Result<bool, String> {
    let id = safe_id(&app_id)?;
    let label = format!("app-{}", id);
    let Some(w) = app.get_webview_window(&label) else { return Ok(false) };
    write_shell(&app, &id, &html)?;
    w.eval("location.reload()").map_err(|e| e.to_string())?;
    Ok(true)
}

#[tauri::command]
pub async fn app_window_open(app: AppHandle, app_id: String, title: String, html: String) -> Result<String, String> {
    let id = safe_id(&app_id)?;
    let file = write_shell(&app, &id, &html)?;
    let url = Url::from_file_path(&file).map_err(|_| "Ruta no válida".to_string())?;
    let label = format!("app-{}", id);
    if let Some(w) = app.get_webview_window(&label) {          // already open: what it is now, in front (closing it to open it again lost it)
        w.eval("location.reload()").map_err(|e| e.to_string())?;
        let _ = w.unminimize();
        let _ = w.show();
        w.set_focus().map_err(|e| e.to_string())?;
        return Ok(label);
    }
    let own = url.clone();
    let title: String = title.chars().take(120).collect();
    WebviewWindowBuilder::new(&app, &label, WebviewUrl::External(url))
        .title(if title.is_empty() { "App NEO".to_string() } else { title })
        .inner_size(1100.0, 760.0)
        .on_navigation(move |next| next.scheme() == "file" && next.path() == own.path())
        .build()
        .map_err(|e| e.to_string())?;
    Ok(label)
}

/// 25-dic · an app the person made generates with NEO, so its window is NEO's own page with only the app in it (the same session; the app
/// itself stays in its isolated frame). The window goes nowhere else, and it is not in the capabilities.
#[tauri::command]
pub async fn app_window_alone(app: AppHandle, app_id: String, title: String) -> Result<String, String> {
    let id = safe_id(&app_id)?;
    let label = format!("alone-{}", id);
    if let Some(w) = app.get_webview_window(&label) {
        let _ = w.unminimize();
        let _ = w.show();
        w.set_focus().map_err(|e| e.to_string())?;
        return Ok(label);
    }
    let home = app.get_webview_window("main").and_then(|w| w.url().ok()).ok_or_else(|| "Abre NEO primero".to_string())?;
    let title: String = title.chars().take(120).collect();
    WebviewWindowBuilder::new(&app, &label, WebviewUrl::App(format!("app/studio?tab=apps&open_app={}&alone=1", id).into()))
        .title(if title.is_empty() { "App NEO".to_string() } else { title })
        .inner_size(1100.0, 760.0)
        .on_navigation(move |next| (next.scheme(), next.host_str(), next.port()) == (home.scheme(), home.host_str(), home.port()) || next.scheme() == "about" || next.scheme() == "blob")
        .build()
        .map_err(|e| e.to_string())?;
    Ok(label)
}
