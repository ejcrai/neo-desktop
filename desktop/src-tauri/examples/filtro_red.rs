//! 21-dic · live test of NEO Browser's network filter (browser::install_request_guard) in a real WebView2.
//! Only the test page itself is let through; everything it then asks for (an iframe, an image, a fetch, a WebSocket (stopped by NEO's page script) to 127.0.0.1 and
//! 127.0.0.2) must be stopped by the filter, as it would be in a project tab. The test server counts what really reached it.
//! Usage: cargo run --example filtro_red -- http://127.0.0.1:18765/pagina.html [http://127.0.0.1:18765/w]   (closes itself after 8 s)
#[cfg(windows)]
fn main() {
    use tao::{event::Event, event_loop::{ControlFlow, EventLoop}, window::WindowBuilder};
    use wry::{WebViewBuilder, WebViewExtWindows};
    let page = std::env::args().nth(1).expect("the page");
    let ev = EventLoop::new();
    let win = WindowBuilder::new().with_title("NEO filtro de red (prueba)").build(&ev).unwrap();
    let wv = WebViewBuilder::new().with_url("about:blank").build(&win).unwrap();
    let main = page.clone();
    // the site's own files (a second argument: their folder) pass, as a public site's would; everything else is judged
    let site = std::env::args().nth(2).unwrap_or_default();
    neo_desktop_lib::browser::install_request_guard(wv.controller(), wv.environment(), Box::new(move |u| {
        let ok = u == main || (!site.is_empty() && u.starts_with(&site) && !u.contains("neo-guard.invalid"))
            || neo_desktop_lib::browser::resource_allowed_with(u, &neo_desktop_lib::browser::resolve_cached);
        println!("PETICION {} {}", if ok { "PASA" } else { "BLOQUEADA" }, u);
        ok
    }), Box::new(|r| {
        println!("GUARDIA WEBSOCKET {}", if r.is_ok() { "PUESTA" } else { "FALLO" });
        READY.store(true, std::sync::atomic::Ordering::SeqCst);
    })).unwrap();
    static READY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let mut loaded = false;
    let mut asked = false;
    let start = std::time::Instant::now();
    ev.run(move |e, _, cf| {
        *cf = ControlFlow::WaitUntil(std::time::Instant::now() + std::time::Duration::from_millis(200));
        if !loaded && READY.load(std::sync::atomic::Ordering::SeqCst) {
            loaded = true;
            wv.load_url(&page).unwrap();
        }
        if !asked && start.elapsed().as_secs() >= 6 {
            asked = true;
            let _ = wv.evaluate_script_with_callback("document.title", |t| println!("INTENTOS DE LA PAGINA {t}"));
        }
        let _ = (&wv, &e);
        if start.elapsed().as_secs() >= 8 {
            *cf = ControlFlow::Exit;
        }
        if let Event::LoopDestroyed = e {}
    });
}

#[cfg(not(windows))]
fn main() {}
