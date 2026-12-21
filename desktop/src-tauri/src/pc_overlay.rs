// F34 · NEO's own pointer while it uses the PC (Eduardo, 20-dic-2026): the person sees where NEO is about to act.
//
// Two windows on the screen NEO drives (the primary monitor, physical pixels, any scale): a frame with the label «NEO está usando tu PC ·
// mueve el ratón o pulsa una tecla para detenerlo» (pc_guard), and NEO's pointer, which glides to the target before each click and makes a small ring on it.
// Both are layered, always on top, never take focus and let every click pass through (WS_EX_TRANSPARENT | WS_EX_LAYERED |
// WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE), and both are left out of screen captures (WDA_EXCLUDEFROMCAPTURE): the model never sees them and
// they never change its aim. They live on their own thread with its own message loop, and hide by themselves after a few quiet seconds.
// Windows only; anywhere else every call does nothing.

#[cfg(windows)]
pub use imp::{glide, hide, show, tap};

#[cfg(not(windows))]
pub fn show(_left: i32, _top: i32, _w: i32, _h: i32, _dpi: u32) {}
#[cfg(not(windows))]
pub fn glide(_x: i32, _y: i32) {}
#[cfg(not(windows))]
pub fn tap() {}
#[cfg(not(windows))]
pub fn hide() {}

/// The arrow of NEO's pointer, in a 64×64 box whose center is the tip (pure geometry: tested without a screen).
pub fn arrow_contains(px: f32, py: f32) -> bool {
    // tip at (0,0); the arrow points up-left, like a cursor
    const P: [(f32, f32); 7] = [(0.0, 0.0), (0.0, 22.0), (6.0, 16.5), (10.5, 26.0), (14.5, 24.0), (10.0, 14.5), (17.5, 14.5)];
    let mut inside = false;
    let mut j = P.len() - 1;
    for i in 0..P.len() {
        let (xi, yi) = P[i];
        let (xj, yj) = P[j];
        if (yi > py) != (yj > py) && px < (xj - xi) * (py - yi) / (yj - yi) + xi {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// How long the pointer takes to glide: longer for a longer way, never slow.
pub fn glide_ms(dx: i32, dy: i32) -> u64 {
    let d = ((dx * dx + dy * dy) as f64).sqrt();
    (160.0 + d * 0.18).clamp(160.0, 420.0) as u64
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::{null, null_mut};
    use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Graphics::Gdi::*;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::HiDpi::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    const QUIET: Duration = Duration::from_secs(8);
    const ACCENT: (u8, u8, u8) = (0xE0, 0x73, 0x2A);

    enum Cmd {
        Show(i32, i32, i32, i32, u32),
        Glide(i32, i32, Sender<()>),
        Tap(Sender<()>),
        Hide,
    }

    fn tx() -> &'static Mutex<Sender<Cmd>> {
        static TX: OnceLock<Mutex<Sender<Cmd>>> = OnceLock::new();
        TX.get_or_init(|| {
            let (tx, rx) = channel();
            std::thread::Builder::new().name("neo-pc-overlay".into()).spawn(move || run(rx)).ok();
            Mutex::new(tx)
        })
    }

    fn send(c: Cmd) {
        if let Ok(t) = tx().lock() {
            let _ = t.send(c);
        }
    }

    pub fn show(left: i32, top: i32, w: i32, h: i32, dpi: u32) {
        send(Cmd::Show(left, top, w, h, dpi));
    }
    /// Glides NEO's pointer to (x, y), physical pixels of the virtual screen; returns when it is there (at most ~0.6 s).
    pub fn glide(x: i32, y: i32) {
        let (t, r) = channel();
        send(Cmd::Glide(x, y, t));
        let _ = r.recv_timeout(Duration::from_millis(700));
    }
    pub fn tap() {
        let (t, r) = channel();
        send(Cmd::Tap(t));
        let _ = r.recv_timeout(Duration::from_millis(400));
    }
    pub fn hide() {
        send(Cmd::Hide);
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe extern "system" fn proc_(h: HWND, m: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        if m == WM_NCHITTEST {
            return HTTRANSPARENT as LRESULT;
        }
        DefWindowProcW(h, m, w, l)
    }

    unsafe fn window(class: &[u16]) -> HWND {
        let ex = WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST;
        let h = CreateWindowExW(ex, class.as_ptr(), class.as_ptr(), WS_POPUP, 0, 0, 1, 1, null_mut(), null_mut(), GetModuleHandleW(null()), null());
        // never in a screenshot: the model does not see it (only a test build may show it, to check how it looks)
        if !h.is_null() && std::env::var("NEO_PC_OVERLAY_IN_CAPTURE").ok().as_deref() != Some("1") {
            SetWindowDisplayAffinity(h, WDA_EXCLUDEFROMCAPTURE);
        }
        h
    }

    /// Paints premultiplied BGRA pixels into a layered window at (x, y).
    unsafe fn paint(h: HWND, x: i32, y: i32, w: i32, hgt: i32, px: &[u32]) {
        let screen = GetDC(null_mut());
        let mem = CreateCompatibleDC(screen);
        let mut bi: BITMAPINFO = std::mem::zeroed();
        bi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
        bi.bmiHeader.biWidth = w;
        bi.bmiHeader.biHeight = -hgt;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        let mut bits: *mut c_void = null_mut();
        let bmp = CreateDIBSection(mem, &bi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        if !bmp.is_null() && !bits.is_null() {
            std::ptr::copy_nonoverlapping(px.as_ptr(), bits as *mut u32, (w * hgt) as usize);
            let old = SelectObject(mem, bmp as HGDIOBJ);
            let blend = BLENDFUNCTION { BlendOp: AC_SRC_OVER as u8, BlendFlags: 0, SourceConstantAlpha: 255, AlphaFormat: AC_SRC_ALPHA as u8 };
            let dst = POINT { x, y };
            let size = SIZE { cx: w, cy: hgt };
            let src = POINT { x: 0, y: 0 };
            UpdateLayeredWindow(h, screen, &dst, &size, mem, &src, 0, &blend, ULW_ALPHA);
            SelectObject(mem, old);
            DeleteObject(bmp as HGDIOBJ);
        }
        DeleteDC(mem);
        ReleaseDC(null_mut(), screen);
    }

    fn pm(r: u8, g: u8, b: u8, a: u8) -> u32 {
        let f = |c: u8| (c as u32 * a as u32 / 255) as u32;
        (a as u32) << 24 | f(r) << 16 | f(g) << 8 | f(b)
    }

    /// The frame and its label, drawn once per screen: a thin accent border and a dark pill with the words, top center.
    unsafe fn frame_pixels(w: i32, h: i32, k: f32) -> Vec<u32> {
        let mut px = vec![0u32; (w * h) as usize];
        let b = (3.0 * k).round().max(2.0) as i32;
        let edge = pm(ACCENT.0, ACCENT.1, ACCENT.2, 200);
        for y in 0..h {
            for x in 0..w {
                if x < b || y < b || x >= w - b || y >= h - b {
                    px[(y * w + x) as usize] = edge;
                }
            }
        }
        // the label: GDI writes the text onto an opaque pill in a small bitmap, then its alpha is set
        let text = wide("NEO está usando tu PC · mueve el ratón o pulsa una tecla para detenerlo");
        let n = (text.len() - 1) as i32;
        let screen = GetDC(null_mut());
        let mem = CreateCompatibleDC(screen);
        let font_h = -(14.0 * k).round() as i32;
        let face = wide("Segoe UI Semibold");
        let font = CreateFontW(font_h, 0, 0, 0, 600, 0, 0, 0, DEFAULT_CHARSET as u32, 0, 0, CLEARTYPE_QUALITY as u32, 0, face.as_ptr());
        let oldf = SelectObject(mem, font as HGDIOBJ);
        let mut sz = SIZE { cx: 0, cy: 0 };
        GetTextExtentPoint32W(mem, text.as_ptr(), n, &mut sz);
        let (pw, ph) = (sz.cx + (28.0 * k) as i32, sz.cy + (12.0 * k) as i32);
        let mut bi: BITMAPINFO = std::mem::zeroed();
        bi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
        bi.bmiHeader.biWidth = pw;
        bi.bmiHeader.biHeight = -ph;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        let mut bits: *mut c_void = null_mut();
        let bmp = CreateDIBSection(mem, &bi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        if !bmp.is_null() && !bits.is_null() {
            let oldb = SelectObject(mem, bmp as HGDIOBJ);
            let pill = std::slice::from_raw_parts_mut(bits as *mut u32, (pw * ph) as usize);
            pill.iter_mut().for_each(|p| *p = 0x00201A16);
            SetBkMode(mem, TRANSPARENT as i32);
            SetTextColor(mem, 0x00FFFFFF);
            TextOutW(mem, (14.0 * k) as i32, (6.0 * k) as i32, text.as_ptr(), n);
            GdiFlush();
            let r = ph as f32 / 2.0;
            let (ox, oy) = ((w - pw) / 2, b + (10.0 * k) as i32);
            for y in 0..ph {
                for x in 0..pw {
                    // rounded ends: outside the two half circles stays clear
                    let cx = if (x as f32) < r { r } else if (x as f32) > pw as f32 - r { pw as f32 - r } else { x as f32 };
                    let d = ((x as f32 + 0.5 - cx).powi(2) + (y as f32 + 0.5 - r).powi(2)).sqrt();
                    if d > r {
                        continue;
                    }
                    let c = pill[(y * pw + x) as usize];
                    let (rr, gg, bb) = ((c >> 16) as u8, (c >> 8) as u8, c as u8);
                    let (tx, ty) = (ox + x, oy + y);
                    if tx >= 0 && ty >= 0 && tx < w && ty < h {
                        px[(ty * w + tx) as usize] = pm(rr, gg, bb, 235);
                    }
                }
            }
            SelectObject(mem, oldb);
            DeleteObject(bmp as HGDIOBJ);
        }
        SelectObject(mem, oldf);
        DeleteObject(font as HGDIOBJ);
        DeleteDC(mem);
        ReleaseDC(null_mut(), screen);
        px
    }

    /// NEO's pointer (and, with `ring` > 0, the ring of a click of that radius), in a square whose center is the tip.
    fn pointer_pixels(s: i32, k: f32, ring: f32) -> Vec<u32> {
        let mut px = vec![0u32; (s * s) as usize];
        let c = s as f32 / 2.0;
        for y in 0..s {
            for x in 0..s {
                let (mut fill, mut edge) = (0u32, 0u32);
                for (sx, sy) in [(0.25, 0.25), (0.75, 0.25), (0.25, 0.75), (0.75, 0.75)] {
                    let (ux, uy) = ((x as f32 + sx - c) / k, (y as f32 + sy - c) / k);
                    if arrow_contains(ux, uy) {
                        fill += 1;
                    } else if [(-1.4, 0.0), (1.4, 0.0), (0.0, -1.4), (0.0, 1.4)].iter().any(|(ex, ey)| arrow_contains(ux + ex, uy + ey)) {
                        edge += 1;
                    }
                }
                let i = (y * s + x) as usize;
                if fill > 0 {
                    let a = (fill * 255 / 4) as u8;
                    px[i] = pm(ACCENT.0, ACCENT.1, ACCENT.2, a.max(if edge > 0 { 255 } else { 0 }));
                } else if edge > 0 {
                    px[i] = pm(255, 255, 255, (edge * 255 / 4) as u8);
                }
                if ring > 0.0 {
                    let d = (((x as f32 + 0.5 - c).powi(2) + (y as f32 + 0.5 - c).powi(2)).sqrt() - ring * k).abs();
                    if d < 1.6 * k && px[i] == 0 {
                        px[i] = pm(ACCENT.0, ACCENT.1, ACCENT.2, (200.0 * (1.0 - d / (1.6 * k))) as u8);
                    }
                }
            }
        }
        px
    }

    struct Ui {
        frame: HWND,
        pointer: HWND,
        k: f32,
        size: i32,
        at: (i32, i32),
        shown: bool,
        screen: (i32, i32, i32, i32, u32),
        last: Instant,
    }

    impl Ui {
        unsafe fn pointer_at(&mut self, x: i32, y: i32, ring: f32) {
            let px = pointer_pixels(self.size, self.k, ring);
            paint(self.pointer, x - self.size / 2, y - self.size / 2, self.size, self.size, &px);
            self.at = (x, y);
        }
        unsafe fn show(&mut self, l: i32, t: i32, w: i32, h: i32, dpi: u32) {
            self.last = Instant::now();
            if self.shown && self.screen == (l, t, w, h, dpi) {
                return;
            }
            self.k = dpi.max(96) as f32 / 96.0;
            self.size = (64.0 * self.k).round() as i32;
            let px = frame_pixels(w, h, self.k);
            paint(self.frame, l, t, w, h, &px);
            ShowWindow(self.frame, SW_SHOWNOACTIVATE);
            if !self.shown {
                let mut p = POINT { x: l + w / 2, y: t + h / 2 };
                GetCursorPos(&mut p);
                self.at = (p.x, p.y);
            }
            let (x, y) = self.at;
            self.pointer_at(x, y, 0.0);
            ShowWindow(self.pointer, SW_SHOWNOACTIVATE);
            self.screen = (l, t, w, h, dpi);
            self.shown = true;
        }
        unsafe fn hide(&mut self) {
            ShowWindow(self.frame, SW_HIDE);
            ShowWindow(self.pointer, SW_HIDE);
            self.shown = false;
        }
    }

    fn pump() {
        unsafe {
            let mut m: MSG = std::mem::zeroed();
            while PeekMessageW(&mut m, null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&m);
                DispatchMessageW(&m);
            }
        }
    }

    fn run(rx: Receiver<Cmd>) {
        unsafe {
            SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            let class = wide("NeoPcOverlay");
            let mut wc: WNDCLASSW = std::mem::zeroed();
            wc.lpfnWndProc = Some(proc_);
            wc.hInstance = GetModuleHandleW(null());
            wc.lpszClassName = class.as_ptr();
            RegisterClassW(&wc);
            let mut ui = Ui { frame: window(&class), pointer: window(&class), k: 1.0, size: 64, at: (0, 0), shown: false,
                              screen: (0, 0, 0, 0, 0), last: Instant::now() };
            if ui.frame.is_null() || ui.pointer.is_null() {
                return; // no overlay on this computer: NEO still acts, the person still has the stop corner
            }
            loop {
                pump();
                match rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(Cmd::Show(l, t, w, h, dpi)) => ui.show(l, t, w, h, dpi),
                    Ok(Cmd::Glide(x, y, done)) => {
                        ui.last = Instant::now();
                        if ui.shown {
                            let (x0, y0) = ui.at;
                            let ms = glide_ms(x - x0, y - y0);
                            let start = Instant::now();
                            loop {
                                let t = (start.elapsed().as_millis() as f32 / ms as f32).min(1.0);
                                let e = 1.0 - (1.0 - t).powi(3); // ease-out
                                let (px, py) = (x0 + ((x - x0) as f32 * e) as i32, y0 + ((y - y0) as f32 * e) as i32);
                                ui.pointer_at(px, py, 0.0);
                                pump();
                                if t >= 1.0 {
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(12));
                            }
                        }
                        let _ = done.send(());
                    }
                    Ok(Cmd::Tap(done)) => {
                        ui.last = Instant::now();
                        if ui.shown {
                            let (x, y) = ui.at;
                            for r in [6.0, 10.0, 14.0, 18.0, 22.0] {
                                ui.pointer_at(x, y, r);
                                pump();
                                std::thread::sleep(Duration::from_millis(22));
                            }
                            ui.pointer_at(x, y, 0.0);
                        }
                        let _ = done.send(());
                    }
                    Ok(Cmd::Hide) => ui.hide(),
                    Err(RecvTimeoutError::Timeout) => {
                        if ui.shown && ui.last.elapsed() > QUIET {
                            ui.hide();
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => return,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pointer_is_an_arrow_whose_tip_is_the_target() {
        assert!(arrow_contains(1.0, 3.0)); // just below the tip, inside
        assert!(arrow_contains(5.0, 12.0));
        assert!(!arrow_contains(-1.0, 3.0)); // left of the tip: outside
        assert!(!arrow_contains(3.0, -1.0)); // above the tip: outside
        assert!(!arrow_contains(20.0, 3.0));
    }

    #[test]
    fn gliding_is_quick_and_bounded() {
        assert_eq!(glide_ms(0, 0), 160);
        assert!(glide_ms(800, 600) <= 420);
        assert!(glide_ms(300, 0) > 160);
    }
}
