//! F34 · Computer use in My PC: NEO's own local executor of the action language v1 (screenshot, click, double click, right click,
//! move, drag, scroll, type, key, wait). It is the only part that touches the person's screen, mouse and keyboard; which model
//! decides the actions (Claude, OpenAI or Gemini, through their adapters) is decided above it, and every action passes NEO's
//! permission first.
//!
//! - Physical pixels of the primary display, whatever Windows' scale (100, 125, 150 %…): every call runs with the thread in
//!   per-monitor DPI awareness v2, and the mouse is aimed with SendInput's absolute 16-bit axis over the virtual desktop.
//!   The aiming formula follows DeskDive's `plan::absolute` (lymvista/DeskDive, MIT or Apache-2.0): the center of the pixel.
//! - Stop at any moment: moving the mouse to the top-left corner of the main screen stops the next action (and the whole run).
//! - Never on vetoed apps: password managers, banking or security settings in front → the action is refused.
//! - Windows only for now; elsewhere it says so.

use serde_json::{json, Value};

pub const PC_DO: [&str; 12] = ["screen", "screenshot", "controls", "click", "double_click", "right_click", "move", "drag", "scroll", "type", "key", "wait"];

/// Apps the agent never drives (the foreground window's program, lower case, without .exe).
pub const VETOED: [&str; 16] = [
    "1password", "keepass", "keepassxc", "bitwarden", "lastpass", "dashlane", "enpass", "nordpass", "roboform", "keeper",
    "credentialuibroker", "consent", "secpol", "regedit", "securityhealthui", "sechealthui",
];

/// The corner that stops the agent: within this many physical pixels of the main screen's top-left corner.
pub const STOP_CORNER: i32 = 6;

pub fn vetoed(program: &str) -> bool {
    let p = program.rsplit(['\\', '/']).next().unwrap_or(program).to_lowercase();
    let p = p.strip_suffix(".exe").unwrap_or(&p);
    VETOED.iter().any(|v| p == *v || (v.len() > 5 && p.starts_with(v)))
}

/// SendInput's absolute axis: the center of an addressable physical pixel of the virtual desktop (after DeskDive `plan::absolute`).
pub fn absolute(pixel: i32, origin: i32, extent: u32) -> Option<i32> {
    let offset = i64::from(pixel) - i64::from(origin);
    if !(0..i64::from(extent)).contains(&offset) || extent > 65536 || extent == 0 {
        return None;
    }
    let (offset, extent) = (offset as u64, u64::from(extent));
    let first = (offset << 16).div_ceil(extent);
    let center = ((2 * offset + 1) << 15) / extent;
    Some(center.max(first) as i32)
}

/// A key chord as Windows virtual-key codes: «ctrl+shift+s», «Enter», «alt+F4», «win», «Page_Down».
pub fn chord(raw: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for part in raw.split(['+', ' ']).filter(|s| !s.is_empty()) {
        let k = part.trim().to_lowercase().replace(['_', '-'], "");
        let vk: u16 = match k.as_str() {
            "ctrl" | "control" => 0x11,
            "shift" => 0x10,
            "alt" | "option" => 0x12,
            "win" | "super" | "meta" | "cmd" | "command" => 0x5B,
            "enter" | "return" => 0x0D,
            "tab" => 0x09,
            "esc" | "escape" => 0x1B,
            "backspace" | "back" => 0x08,
            "delete" | "del" => 0x2E,
            "insert" | "ins" => 0x2D,
            "home" => 0x24,
            "end" => 0x23,
            "pageup" | "prior" => 0x21,
            "pagedown" | "next" => 0x22,
            "left" | "arrowleft" => 0x25,
            "up" | "arrowup" => 0x26,
            "right" | "arrowright" => 0x27,
            "down" | "arrowdown" => 0x28,
            "space" => 0x20,
            "capslock" => 0x14,
            "printscreen" | "print" => 0x2C,
            s if s.len() == 1 && s.chars().all(|c| c.is_ascii_alphanumeric()) => s.to_ascii_uppercase().as_bytes()[0] as u16,
            s if s.starts_with('f') && s[1..].parse::<u16>().map(|n| (1..=24).contains(&n)).unwrap_or(false) => 0x6F + s[1..].parse::<u16>().unwrap(),
            _ => return Err(format!("unknown key «{part}»")),
        };
        out.push(vk);
    }
    if out.is_empty() || out.len() > 5 {
        return Err("a key or a chord of up to 5 keys, like ctrl+s".to_string());
    }
    Ok(out)
}

fn num(a: &Value, k: &str) -> Option<i64> {
    a.get(k).and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f.round() as i64)).or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())))
}

/// What the executor will do, checked before it touches anything (coordinates are physical pixels of the main screen).
#[derive(Debug, Clone, PartialEq)]
pub enum Act {
    Screen,
    Shot { max_width: u32 },
    Controls { scale: f64 },
    Click { x: i32, y: i32, button: u8, count: u8 },
    Move { x: i32, y: i32 },
    Drag { x: i32, y: i32, to_x: i32, to_y: i32 },
    Scroll { x: i32, y: i32, dx: i32, dy: i32 },
    Type { text: String },
    Key { keys: Vec<u16> },
    Wait { ms: u64 },
}

pub fn parse(a: &Value, w: i32, h: i32) -> Result<Act, String> {
    let what = a.get("do").and_then(|v| v.as_str()).unwrap_or_default().to_lowercase();
    let xy = |kx: &str, ky: &str| -> Result<(i32, i32), String> {
        let (x, y) = (num(a, kx).ok_or(format!("{kx} is needed"))?, num(a, ky).ok_or(format!("{ky} is needed"))?);
        if x < 0 || y < 0 || x >= w as i64 || y >= h as i64 {
            return Err(format!("({x}, {y}) is outside the screen ({w}×{h})"));
        }
        if x < STOP_CORNER as i64 && y < STOP_CORNER as i64 {
            return Err("the top-left corner is the person's stop: NEO never aims there".to_string());
        }
        Ok((x as i32, y as i32))
    };
    Ok(match what.as_str() {
        "screen" => Act::Screen,
        "screenshot" => Act::Shot { max_width: num(a, "max_width").unwrap_or(1280).clamp(320, 2560) as u32 },
        // the controls of the window in front (UI Automation); `scale` puts their places in the screenshot's pixels, as the model sees them
        "controls" => Act::Controls { scale: a.get("scale").and_then(|v| v.as_f64()).filter(|s| *s > 0.05 && *s <= 1.0).unwrap_or(1.0) },
        "click" | "double_click" | "right_click" => {
            let (x, y) = xy("x", "y")?;
            let button = match (what.as_str(), a.get("button").and_then(|v| v.as_str()).unwrap_or("left")) {
                ("right_click", _) | (_, "right") => 2,
                (_, "middle") => 3,
                _ => 1,
            };
            Act::Click { x, y, button, count: if what == "double_click" { 2 } else { num(a, "count").unwrap_or(1).clamp(1, 3) as u8 } }
        }
        "move" => {
            let (x, y) = xy("x", "y")?;
            Act::Move { x, y }
        }
        "drag" => {
            let (x, y) = xy("x", "y")?;
            let (to_x, to_y) = xy("to_x", "to_y")?;
            Act::Drag { x, y, to_x, to_y }
        }
        "scroll" => {
            let (x, y) = xy("x", "y")?;
            let n = num(a, "amount").unwrap_or(3).clamp(1, 20) as i32;
            let (dx, dy) = match a.get("direction").and_then(|v| v.as_str()).unwrap_or("down") {
                "up" => (0, n),
                "down" => (0, -n),
                "left" => (-n, 0),
                "right" => (n, 0),
                _ => return Err("scroll goes up, down, left or right".to_string()),
            };
            Act::Scroll { x, y, dx, dy }
        }
        "type" => {
            let text = a.get("text").and_then(|v| v.as_str()).unwrap_or_default().to_string();
            if text.is_empty() || text.chars().count() > 2000 {
                return Err("type needs a text of up to 2000 characters".to_string());
            }
            Act::Type { text }
        }
        "key" => Act::Key { keys: chord(a.get("keys").and_then(|v| v.as_str()).unwrap_or_default())? },
        "wait" => Act::Wait { ms: num(a, "ms").unwrap_or(1000).clamp(50, 10_000) as u64 },
        _ => return Err(format!("pc.do does: {}", PC_DO.join(", "))),
    })
}

/// 21-dic (ChatGPT's review, finding 2) · one action as the plain input events it sends, so the person's takeover is checked before EACH
/// event (not once per action): a drag, a run of clicks or a long text stop at once, and only what NEO left pressed is let go.
#[derive(Debug, Clone, PartialEq)]
pub enum Ev {
    Glide { x: i32, y: i32 },   // NEO's own pointer shows the target (draws only)
    Move { x: i32, y: i32 },
    Down(u8),
    Up(u8),
    Wheel { dx: i32, dy: i32 },
    KeyDown(u16),
    KeyUp(u16),
    Uni { u: u16, up: bool },
    Sleep(u64),
    Tap,                        // NEO's pointer marks the click (draws only)
}

pub fn plan(act: &Act) -> Vec<Ev> {
    let mut v = Vec::new();
    match act {
        Act::Move { x, y } => v.extend([Ev::Glide { x: *x, y: *y }, Ev::Move { x: *x, y: *y }]),
        Act::Click { x, y, button, count } => {
            v.extend([Ev::Glide { x: *x, y: *y }, Ev::Move { x: *x, y: *y }, Ev::Sleep(40)]);
            for _ in 0..*count {
                v.extend([Ev::Down(*button), Ev::Up(*button), Ev::Sleep(60)]);
            }
            v.push(Ev::Tap);
        }
        Act::Drag { x, y, to_x, to_y } => {
            v.extend([Ev::Glide { x: *x, y: *y }, Ev::Move { x: *x, y: *y }, Ev::Sleep(40), Ev::Down(1)]);
            for i in 1..=12 {
                v.extend([Ev::Move { x: x + (to_x - x) * i / 12, y: y + (to_y - y) * i / 12 }, Ev::Sleep(25)]);
            }
            v.push(Ev::Up(1));
        }
        Act::Scroll { x, y, dx, dy } => v.extend([Ev::Glide { x: *x, y: *y }, Ev::Move { x: *x, y: *y }, Ev::Sleep(40), Ev::Wheel { dx: *dx, dy: *dy }]),
        Act::Type { text } => {
            for ch in text.chars() {
                if ch == '\n' {
                    v.extend([Ev::KeyDown(0x0D), Ev::KeyUp(0x0D)]);
                    continue;
                }
                let mut b = [0u16; 2];
                for u in ch.encode_utf16(&mut b).iter() {
                    v.extend([Ev::Uni { u: *u, up: false }, Ev::Uni { u: *u, up: true }]);
                }
            }
        }
        Act::Key { keys } => {
            v.extend(keys.iter().map(|k| Ev::KeyDown(*k)));
            v.extend(keys.iter().rev().map(|k| Ev::KeyUp(*k)));
        }
        Act::Wait { ms } => {
            let mut left = *ms;
            while left > 0 {                                  // in small slices: a stop during a wait is seen at once
                let n = left.min(100);
                v.push(Ev::Sleep(n));
                left -= n;
            }
        }
        Act::Screen | Act::Shot { .. } | Act::Controls { .. } => {}
    }
    v
}

/// Sends the events one by one. Before each, `stopped` is asked; if the person took over (or an event fails), what NEO holds pressed
/// (a mouse button, a key) is released, in reverse order, and nothing else is sent. Ok(None): all sent; Ok(Some(why)): stopped.
pub fn drive(evs: &[Ev], stopped: &mut dyn FnMut() -> Option<String>, emit: &mut dyn FnMut(&Ev) -> Result<(), String>) -> Result<Option<String>, String> {
    let mut held: Vec<Ev> = Vec::new();                       // the event that lets go of each thing pressed
    let release = |held: &mut Vec<Ev>, emit: &mut dyn FnMut(&Ev) -> Result<(), String>| {
        while let Some(up) = held.pop() {
            let _ = emit(&up);
        }
    };
    for ev in evs {
        if let Some(why) = stopped() {
            release(&mut held, emit);
            return Ok(Some(why));
        }
        if let Err(e) = emit(ev) {
            release(&mut held, emit);
            return Err(e);
        }
        match ev {
            Ev::Down(b) => held.push(Ev::Up(*b)),
            Ev::KeyDown(k) => held.push(Ev::KeyUp(*k)),
            Ev::Uni { u, up: false } => held.push(Ev::Uni { u: *u, up: true }),
            Ev::Up(_) | Ev::KeyUp(_) | Ev::Uni { up: true, .. } => {
                if let Some(i) = held.iter().rposition(|h| h == ev) {
                    held.remove(i);
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

/// 21-dic (review, point a) · the top-level windows as NEO last saw them (z-order, top first: an id and its rectangle).
pub type Layout = Vec<(isize, [i32; 4])>;

/// The window that receives a press at (x, y) in a layout: the first one, top down, whose rectangle holds the point.
pub fn top_at(layout: &Layout, x: i32, y: i32) -> Option<(isize, [i32; 4])> {
    layout.iter().find(|(_, r)| x >= r[0] && y >= r[1] && x < r[2] && y < r[3]).copied()
}

/// Whether a press at (x, y) still lands where NEO looked: the same window, in the same place. A window that appeared over the target, or
/// the target window moved, means the step is not done (the model looks again).
pub fn same_target(seen: &Layout, now: &Layout, x: i32, y: i32) -> Result<(), String> {
    if top_at(seen, x, y) == top_at(now, x, y) {
        Ok(())
    } else {
        Err("Not done: the window at that place changed since NEO looked (another window appeared or moved): take a new screenshot".to_string())
    }
}

/// One step on the person's computer. `run_id` lets Pause / Stop cancel a wait.
pub async fn pc_do(a: &Value) -> Value {
    #[cfg(windows)]
    {
        let a = a.clone();
        match tokio::task::spawn_blocking(move || win::step(&a)).await {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => json!({ "ok": false, "error": e }),
            Err(e) => json!({ "ok": false, "error": e.to_string() }),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = a;
        json!({ "ok": false, "error": "Computer use in My PC works on Windows for now" })
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::mem::size_of;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, POINT};
    use windows_sys::Win32::Graphics::Gdi::*;
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};
    use windows_sys::Win32::UI::HiDpi::*;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    /// Physical pixels on this thread while it lives; the thread's previous awareness comes back after.
    struct Physical(DPI_AWARENESS_CONTEXT);
    impl Physical {
        fn enter() -> Self {
            Self(unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) })
        }
    }
    impl Drop for Physical {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { SetThreadDpiAwarenessContext(self.0) };
            }
        }
    }

    #[derive(Clone, Copy)]
    struct Screen {
        left: i32,
        top: i32,
        w: i32,
        h: i32,
        vx: i32,
        vy: i32,
        vw: u32,
        vh: u32,
        dpi: u32,
    }

    fn screen() -> Result<Screen, String> {
        unsafe {
            let mon = MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY);
            let mut mi: MONITORINFO = std::mem::zeroed();
            mi.cbSize = size_of::<MONITORINFO>() as u32;
            if GetMonitorInfoW(mon, &mut mi) == 0 {
                return Err("could not read the main screen".to_string());
            }
            let (mut dx, mut dy) = (96u32, 96u32);
            let _ = GetDpiForMonitor(mon, MDT_EFFECTIVE_DPI, &mut dx, &mut dy);
            let r = mi.rcMonitor;
            Ok(Screen {
                left: r.left,
                top: r.top,
                w: r.right - r.left,
                h: r.bottom - r.top,
                vx: GetSystemMetrics(SM_XVIRTUALSCREEN),
                vy: GetSystemMetrics(SM_YVIRTUALSCREEN),
                vw: GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1) as u32,
                vh: GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1) as u32,
                dpi: dx,
            })
        }
    }

    fn cursor() -> POINT {
        let mut p = POINT { x: 0, y: 0 };
        unsafe { GetPhysicalCursorPos(&mut p) };
        p
    }

    fn front_program() -> String {
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.is_null() {
                return String::new();
            }
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return String::new();
            }
            let mut buf = [0u16; 1024];
            let mut n = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n);
            CloseHandle(h);
            if ok == 0 {
                return String::new();
            }
            String::from_utf16_lossy(&buf[..n as usize])
        }
    }

    fn send(inputs: &[INPUT]) -> Result<(), String> {
        let n = unsafe { SendInput(inputs.len() as u32, inputs.as_ptr(), size_of::<INPUT>() as i32) };
        if n as usize != inputs.len() {
            return Err("Windows refused the input (another app may be in front with more rights)".to_string());
        }
        Ok(())
    }

    fn mouse(flags: u32, dx: i32, dy: i32, data: i32) -> INPUT {
        let mut i: INPUT = unsafe { std::mem::zeroed() };
        i.r#type = INPUT_MOUSE;
        i.Anonymous.mi = MOUSEINPUT { dx, dy, mouseData: data as u32, dwFlags: flags, time: 0, dwExtraInfo: crate::pc_guard::NEO_MARK };
        i
    }

    fn key(vk: u16, scan: u16, flags: u32) -> INPUT {
        let mut i: INPUT = unsafe { std::mem::zeroed() };
        i.r#type = INPUT_KEYBOARD;
        i.Anonymous.ki = KEYBDINPUT { wVk: vk, wScan: scan, dwFlags: flags, time: 0, dwExtraInfo: crate::pc_guard::NEO_MARK };
        i
    }

    fn move_to(s: &Screen, x: i32, y: i32) -> Result<(), String> {
        let (ax, ay) = (absolute(s.left + x, s.vx, s.vw).ok_or("x outside")?, absolute(s.top + y, s.vy, s.vh).ok_or("y outside")?);
        send(&[mouse(MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | MOUSEEVENTF_MOVE, ax, ay, 0)])
    }

    fn button(b: u8) -> (u32, u32) {
        match b {
            2 => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
            3 => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
            _ => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
        }
    }

    fn shot(s: &Screen, max_width: u32) -> Result<Value, String> {
        unsafe {
            let src = GetDC(null_mut());
            let dc = CreateCompatibleDC(src);
            let mut bi: BITMAPINFO = std::mem::zeroed();
            bi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
            bi.bmiHeader.biWidth = s.w;
            bi.bmiHeader.biHeight = -s.h;
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            bi.bmiHeader.biCompression = BI_RGB;
            let mut bits: *mut core::ffi::c_void = null_mut();
            let bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
            if bmp.is_null() || bits.is_null() {
                DeleteDC(dc);
                ReleaseDC(null_mut(), src);
                return Err("could not prepare the screenshot".to_string());
            }
            let old = SelectObject(dc, bmp as HGDIOBJ);
            let ok = BitBlt(dc, 0, 0, s.w, s.h, src, s.left, s.top, SRCCOPY | CAPTUREBLT);
            let len = (s.w * s.h * 4) as usize;
            let bgra = std::slice::from_raw_parts(bits as *const u8, len).to_vec();
            SelectObject(dc, old);
            DeleteObject(bmp as HGDIOBJ);
            DeleteDC(dc);
            ReleaseDC(null_mut(), src);
            if ok == 0 {
                return Err("Windows did not give the screen (a secure desktop may be in front)".to_string());
            }
            let mut rgb = Vec::with_capacity((s.w * s.h * 3) as usize);
            for px in bgra.chunks_exact(4) {
                rgb.extend_from_slice(&[px[2], px[1], px[0]]);
            }
            let img = image::RgbImage::from_raw(s.w as u32, s.h as u32, rgb).ok_or("bad screenshot")?;
            let img = if s.w as u32 > max_width {
                let nh = ((s.h as u64 * max_width as u64) / s.w as u64).max(1) as u32;
                image::imageops::resize(&img, max_width, nh, image::imageops::FilterType::Triangle)
            } else {
                img
            };
            let mut out = Vec::new();
            image::codecs::png::PngEncoder::new(&mut out).write_image(img.as_raw(), img.width(), img.height(), image::ExtendedColorType::Rgb8)
                .map_err(|e| e.to_string())?;
            use base64::Engine as _;
            Ok(json!({ "ok": true, "mime": "image/png", "width": img.width(), "height": img.height(), "screen_width": s.w, "screen_height": s.h,
                       "scale": img.width() as f64 / s.w as f64, "b64": base64::engine::general_purpose::STANDARD.encode(out) }))
        }
    }
    use image::ImageEncoder as _;
    use windows_sys::core::BOOL;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, RECT};

    /// The top-level windows on screen now, top first (hidden, minimised, cloaked and click-through ones left out: they take no press).
    fn layout() -> Layout {
        unsafe extern "system" fn each(h: HWND, l: LPARAM) -> BOOL {
            let out = &mut *(l as *mut Layout);
            if IsWindowVisible(h) == 0 || IsIconic(h) != 0 {
                return 1;
            }
            let ex = GetWindowLongPtrW(h, GWL_EXSTYLE) as u32;
            if ex & WS_EX_TRANSPARENT != 0 {
                return 1;
            }
            let mut cloaked: u32 = 0;
            let _ = windows_sys::Win32::Graphics::Dwm::DwmGetWindowAttribute(h, windows_sys::Win32::Graphics::Dwm::DWMWA_CLOAKED as u32,
                                                                                &mut cloaked as *mut u32 as *mut _, 4);
            if cloaked != 0 {
                return 1;
            }
            let mut r: RECT = std::mem::zeroed();
            if GetWindowRect(h, &mut r) != 0 && r.right > r.left && r.bottom > r.top {
                out.push((h as isize, [r.left, r.top, r.right, r.bottom]));
            }
            1
        }
        let mut out: Layout = Vec::new();
        unsafe { EnumWindows(Some(each), &mut out as *mut Layout as LPARAM) };
        out
    }

    /// What NEO last saw (a screenshot or the controls): the windows and the one in front. Presses and typing are checked against it.
    static SEEN: std::sync::Mutex<Option<(Layout, isize)>> = std::sync::Mutex::new(None);
    /// Every input event really sent (tests: «nothing was done» is counted, not assumed).
    pub static SENT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn remember_seen() {
        if let Ok(mut g) = SEEN.lock() {
            *g = Some((layout(), unsafe { GetForegroundWindow() } as isize));
        }
    }

    /// Point a: the place of a press (or the window that gets typing) is still what NEO looked at; otherwise this step is not done.
    fn still_there(act: &Act, s: &Screen) -> Result<(), String> {
        let seen = SEEN.lock().ok().and_then(|g| g.clone());
        let Some((then, front_then)) = seen else {
            return Err("Not done: NEO has not looked at the screen yet: take a screenshot first".to_string());
        };
        let points: Vec<(i32, i32)> = match act {
            Act::Click { x, y, .. } | Act::Scroll { x, y, .. } => vec![(*x, *y)],
            Act::Drag { x, y, to_x, to_y } => vec![(*x, *y), (*to_x, *to_y)],
            _ => vec![],
        };
        let now = layout();
        for (x, y) in points {
            same_target(&then, &now, s.left + x, s.top + y)?;
        }
        if matches!(act, Act::Type { .. } | Act::Key { .. }) && unsafe { GetForegroundWindow() } as isize != front_then {
            return Err("Not done: another window came to the front since NEO looked (typing would go there): take a new screenshot".to_string());
        }
        Ok(())
    }

    fn emit(s: &Screen, ev: &Ev) -> Result<(), String> {
        let ext = |vk: u16| if matches!(vk, 0x21..=0x28 | 0x2D | 0x2E | 0x5B) { KEYEVENTF_EXTENDEDKEY } else { 0 };
        let r = match ev {
            Ev::Glide { x, y } => {
                crate::pc_overlay::glide(s.left + x, s.top + y);
                return Ok(());
            }
            Ev::Tap => {
                crate::pc_overlay::tap();
                return Ok(());
            }
            Ev::Sleep(ms) => {
                std::thread::sleep(std::time::Duration::from_millis(*ms));
                return Ok(());
            }
            Ev::Move { x, y } => move_to(s, *x, *y),
            Ev::Down(b) => send(&[mouse(button(*b).0, 0, 0, 0)]),
            Ev::Up(b) => send(&[mouse(button(*b).1, 0, 0, 0)]),
            Ev::Wheel { dx, dy } => {
                let mut r = Ok(());
                if *dy != 0 {
                    r = send(&[mouse(MOUSEEVENTF_WHEEL, 0, 0, dy * WHEEL_DELTA as i32)]);
                }
                if r.is_ok() && *dx != 0 {
                    r = send(&[mouse(MOUSEEVENTF_HWHEEL, 0, 0, dx * WHEEL_DELTA as i32)]);
                }
                r
            }
            Ev::KeyDown(k) => send(&[key(*k, 0, ext(*k))]),
            Ev::KeyUp(k) => send(&[key(*k, 0, ext(*k) | KEYEVENTF_KEYUP)]),
            Ev::Uni { u, up } => send(&[key(0, *u, KEYEVENTF_UNICODE | if *up { KEYEVENTF_KEYUP } else { 0 })]),
        };
        if r.is_ok() {
            SENT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        r
    }

    pub fn step(a: &Value) -> Result<Value, String> {
        let _px = Physical::enter();
        if a.get("first").and_then(|v| v.as_bool()).unwrap_or(false) {
            crate::pc_guard::reset();                      // a new run the person allowed starts clean
        }
        let s = screen()?;
        let act = parse(a, s.w, s.h)?;
        let acts = !matches!(act, Act::Screen | Act::Shot { .. } | Act::Controls { .. } | Act::Wait { .. });
        // from now on, the person's own mouse or keyboard stops NEO. 21-dic: an action is sent only if the watch is really in place
        let watch = crate::pc_guard::arm();
        if acts {
            if let Err(e) = watch {
                crate::pc_overlay::hide();
                return Ok(json!({ "ok": false, "stopped": true, "error": e }));
            }
        }
        let corner = || {
            let c = cursor();
            (c.x - s.left).abs() < STOP_CORNER && (c.y - s.top).abs() < STOP_CORNER
        };
        let mut stopped = || {
            if let Some(why) = crate::pc_guard::taken() {
                return Some(why.to_string());
            }
            if corner() {
                return Some("Stopped by the person: the mouse is in the top-left corner".to_string());
            }
            None
        };
        if let Some(why) = stopped() {
            crate::pc_overlay::hide();
            return Ok(json!({ "ok": false, "stopped": true, "error": why }));
        }
        let front = front_program();
        // point b: NEO never drives, reads or even looks at a vetoed app (passwords, banking, security) in front
        if !matches!(act, Act::Screen | Act::Wait { .. }) && vetoed(&front) {
            return Ok(json!({ "ok": false, "error": "NEO never looks at or drives this app (passwords, banking or security): the person does it",
                              "app": front.rsplit('\\').next().unwrap_or_default() }));
        }
        if acts {
            if let Err(e) = still_there(&act, &s) {
                return Ok(json!({ "ok": false, "error": e }));
            }
            crate::pc_overlay::show(s.left, s.top, s.w, s.h, s.dpi);
        }
        match act {
            Act::Screen => {}
            Act::Shot { max_width } => {
                let out = shot(&s, max_width);
                remember_seen();
                return out;
            }
            Act::Controls { scale } => {
                remember_seen();
                return crate::pc_uia::read((s.left, s.top, s.w, s.h), scale, 150).map(|mut v| {
                    v["front_app"] = json!(front.rsplit('\\').next().unwrap_or_default());
                    v
                });
            }
            ref other => {
                let evs = plan(other);
                match drive(&evs, &mut stopped, &mut |ev| emit(&s, ev))? {
                    None => {}
                    Some(why) => {
                        crate::pc_overlay::hide();
                        return Ok(json!({ "ok": false, "stopped": true, "error": why, "partial": true }));
                    }
                }
            }
        }
        let c = cursor();
        Ok(json!({ "ok": true, "did": a.get("do"), "screen_width": s.w, "screen_height": s.h, "dpi": s.dpi, "scale_percent": s.dpi * 100 / 96,
                   "cursor": [c.x - s.left, c.y - s.top], "front_app": front.rsplit('\\').next().unwrap_or_default() }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_action_language_is_checked_before_anything_moves() {
        let p = |v: Value| parse(&v, 1920, 1080);
        assert_eq!(p(json!({"do": "click", "x": 10, "y": 20})).unwrap(), Act::Click { x: 10, y: 20, button: 1, count: 1 });
        assert_eq!(p(json!({"do": "double_click", "x": 10.4, "y": "20"})).unwrap(), Act::Click { x: 10, y: 20, button: 1, count: 2 });
        assert_eq!(p(json!({"do": "right_click", "x": 5, "y": 900})).unwrap(), Act::Click { x: 5, y: 900, button: 2, count: 1 });
        assert_eq!(p(json!({"do": "scroll", "x": 100, "y": 100, "direction": "down", "amount": 2})).unwrap(), Act::Scroll { x: 100, y: 100, dx: 0, dy: -2 });
        assert_eq!(p(json!({"do": "key", "keys": "ctrl+shift+s"})).unwrap(), Act::Key { keys: vec![0x11, 0x10, 0x53] });
        assert_eq!(p(json!({"do": "key", "keys": "alt+F4"})).unwrap(), Act::Key { keys: vec![0x12, 0x73] });
        for bad in [json!({"do": "click", "x": 1920, "y": 5}), json!({"do": "click", "x": -1, "y": 5}), json!({"do": "click", "x": 2, "y": 3}),
                    json!({"do": "click"}), json!({"do": "key", "keys": "ctrl+nada"}), json!({"do": "type", "text": ""}),
                    json!({"do": "run", "text": "cmd"}), json!({"do": "scroll", "x": 50, "y": 50, "direction": "sideways"})] {
            assert!(p(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn aiming_is_the_center_of_the_physical_pixel_at_any_scale() {
        // one 2560-pixel screen (150 % of 1707): the first, middle and last pixels map inside SendInput's axis, never past it
        assert_eq!(absolute(0, 0, 2560), Some(12));
        assert_eq!(absolute(1280, 0, 2560), Some(32780));
        assert!(absolute(2559, 0, 2560).unwrap() <= 65535);
        assert_eq!(absolute(2560, 0, 2560), None);
        // a second screen to the left of the main one: the virtual desktop starts at a negative x
        assert_eq!(absolute(0, -1920, 4480), absolute(1920, 0, 4480));
        for extent in [1280u32, 1600, 1920, 2560, 3840] {             // 100, 125, 150, 200 % of the same desk
            for px in [0, extent as i32 / 3, extent as i32 - 1] {
                let a = absolute(px, 0, extent).unwrap() as u64;
                assert_eq!(((a * extent as u64) >> 16) as i32, px, "pixel {px} of {extent}");
            }
        }
    }

    /// Finding 2 (21-dic): after the person's stop only what NEO holds pressed is released; nothing else is sent.
    #[test]
    fn a_stop_mid_drag_releases_only_the_button() {
        let evs = plan(&Act::Drag { x: 100, y: 100, to_x: 400, to_y: 400 });
        let mut sent: Vec<Ev> = Vec::new();
        let mut n = 0;
        // the person takes over right after the button went down
        let mut stop = || { n += 1; if n > 5 { Some("Stopped by the person: they moved the mouse".to_string()) } else { None } };
        let out = drive(&evs, &mut stop, &mut |e| { sent.push(e.clone()); Ok(()) }).unwrap();
        assert_eq!(out.as_deref(), Some("Stopped by the person: they moved the mouse"));
        assert_eq!(sent[3], Ev::Down(1));
        assert_eq!(sent.len(), 6);                              // 5 events before the stop + the release
        assert_eq!(sent[5], Ev::Up(1));
    }

    #[test]
    fn a_stop_mid_clicks_and_mid_text_sends_nothing_more() {
        let evs = plan(&Act::Click { x: 50, y: 50, button: 1, count: 3 });
        let mut sent = Vec::new();
        let mut n = 0;
        let mut stop = || { n += 1; if n > 8 { Some("x".to_string()) } else { None } };   // after the 2nd press went down and up
        drive(&evs, &mut stop, &mut |e| { sent.push(e.clone()); Ok(()) }).unwrap();
        assert_eq!(sent.iter().filter(|e| **e == Ev::Down(1)).count(), 2);
        assert_eq!(sent.iter().filter(|e| **e == Ev::Up(1)).count(), 2);   // nothing held: nothing to release
        let evs = plan(&Act::Type { text: "hola mundo".into() });
        let mut sent = Vec::new();
        let mut n = 0;
        let mut stop = || { n += 1; if n > 3 { Some("x".to_string()) } else { None } };    // a letter is down
        drive(&evs, &mut stop, &mut |e| { sent.push(e.clone()); Ok(()) }).unwrap();
        assert_eq!(sent, vec![Ev::Uni { u: 'h' as u16, up: false }, Ev::Uni { u: 'h' as u16, up: true }, Ev::Uni { u: 'o' as u16, up: false },
                              Ev::Uni { u: 'o' as u16, up: true }]);
        let evs = plan(&Act::Key { keys: vec![0x11, 0x10, 0x53] });
        let mut sent = Vec::new();
        let mut n = 0;
        let mut stop = || { n += 1; if n > 2 { Some("x".to_string()) } else { None } };     // ctrl and shift down
        drive(&evs, &mut stop, &mut |e| { sent.push(e.clone()); Ok(()) }).unwrap();
        assert_eq!(sent, vec![Ev::KeyDown(0x11), Ev::KeyDown(0x10), Ev::KeyUp(0x10), Ev::KeyUp(0x11)]);
    }

    #[test]
    fn a_failed_event_lets_go_too_and_a_full_run_sends_all() {
        let evs = plan(&Act::Drag { x: 10, y: 10, to_x: 40, to_y: 40 });
        let mut sent = Vec::new();
        let r = drive(&evs, &mut || None, &mut |e| { if *e == (Ev::Move { x: 20, y: 20 }) { return Err("refused".into()); } sent.push(e.clone()); Ok(()) });
        assert!(r.is_err());
        assert_eq!(sent.last(), Some(&Ev::Up(1)));
        let mut count = 0;
        assert_eq!(drive(&evs, &mut || None, &mut |_| { count += 1; Ok(()) }).unwrap(), None);
        assert_eq!(count, evs.len());
    }

    /// Point a (21-dic): a window that appears over the target between the look and the press means the step is not done.
    #[test]
    fn a_window_that_appears_over_the_target_stops_the_press() {
        let calc: Layout = vec![(7, [0, 0, 800, 600]), (1, [0, 0, 2560, 1440])];
        assert!(same_target(&calc, &calc, 100, 100).is_ok());
        let popup: Layout = vec![(9, [50, 50, 300, 200]), (7, [0, 0, 800, 600]), (1, [0, 0, 2560, 1440])];
        assert!(same_target(&calc, &popup, 100, 100).unwrap_err().contains("new screenshot"));
        assert!(same_target(&calc, &popup, 500, 500).is_ok());      // elsewhere the same window is still there
        let moved: Layout = vec![(7, [10, 0, 810, 600]), (1, [0, 0, 2560, 1440])];
        assert!(same_target(&calc, &moved, 100, 100).is_err());
    }

    /// Finding 2 (21-dic), on the real Windows hooks: if they cannot be installed, NEO sends no input at all.
    #[cfg(windows)]
    #[test]
    fn no_hooks_no_actions() {
        use std::sync::atomic::Ordering;
        crate::pc_guard::disarm();
        std::thread::sleep(std::time::Duration::from_millis(200));
        crate::pc_guard::FAIL_INSTALL.store(true, Ordering::SeqCst);
        crate::pc_guard::reset();
        let before = win::SENT.load(Ordering::SeqCst);
        let r = win::step(&json!({"do": "move", "x": 400, "y": 400})).unwrap();
        crate::pc_guard::FAIL_INSTALL.store(false, Ordering::SeqCst);
        assert_eq!(r["ok"], json!(false), "{r}");
        assert!(r["error"].as_str().unwrap().contains("nothing was done"), "{r}");
        assert_eq!(win::SENT.load(Ordering::SeqCst), before);
    }

    #[test]
    fn vetoed_apps_are_never_driven() {
        assert!(vetoed(r"C:\Program Files\1Password\app\8\1Password.exe"));
        assert!(vetoed("KeePassXC.exe"));
        assert!(vetoed("Bitwarden.exe"));
        assert!(!vetoed(r"C:\Windows\System32\notepad.exe"));
        assert!(!vetoed("CalculatorApp.exe"));
    }
}
