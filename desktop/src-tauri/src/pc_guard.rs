// F34 · the person takes over: while NEO uses the PC, the moment the person moves the mouse (more than a nudge), clicks or presses a key,
// NEO stops: its next action is refused and the run ends («Stopped by the person»). It goes on only when the person asks again (a new
// run starts clean). NEO's own input is SendInput's, which Windows marks as injected: only the person's input counts.
// A low-level mouse and keyboard hook on a thread of its own, installed only while NEO is at work. Windows only.

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

/// The person's mouse counts once it has travelled this far (physical pixels, added up since NEO's run started): a bumped desk is not a takeover.
pub const NUDGE: i64 = 24;
/// NEO's own input carries this mark (dwExtraInfo). Everything else is the person's: their hand, or their remote desktop
/// (Parsec, Sunshine, RDP…), which also arrives "injected", so the injected flag alone cannot tell them from NEO.
pub const NEO_MARK: usize = 0x4E45_4F21;

static TAKEN: AtomicBool = AtomicBool::new(false);
static WHY: AtomicI64 = AtomicI64::new(0); // 1 mouse moved, 2 mouse button, 3 key

/// Whether the person took the mouse or keyboard since NEO's run started, and how.
pub fn taken() -> Option<&'static str> {
    if !TAKEN.load(Ordering::SeqCst) {
        return None;
    }
    Some(match WHY.load(Ordering::SeqCst) {
        1 => "Stopped by the person: they moved the mouse",
        2 => "Stopped by the person: they clicked",
        _ => "Stopped by the person: they pressed a key",
    })
}

/// A new run of NEO starts clean (the first screenshot, which the person allowed).
pub fn reset() {
    TAKEN.store(false, Ordering::SeqCst);
    WHY.store(0, Ordering::SeqCst);
    imp::rebase();
}

fn take(why: i64) {
    if !TAKEN.swap(true, Ordering::SeqCst) {
        WHY.store(why, Ordering::SeqCst);
    }
}

/// The person's movement so far plus one step from `from` to `to`; and whether that is more than a nudge.
pub fn travel(so_far: i64, from: (i64, i64), to: (i64, i64)) -> (i64, bool) {
    let (dx, dy) = ((to.0 - from.0) as f64, (to.1 - from.1) as f64);
    let t = so_far + (dx * dx + dy * dy).sqrt().round() as i64;
    (t, t > NUDGE)
}

/// 21-dic (ChatGPT's review, finding 2): whether the hooks are really in place. 0 not yet, 1 both installed, 2 Windows refused one.
static HOOKED: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// Tests only: the next installation of the hooks fails, as when Windows refuses SetWindowsHookExW.
pub static FAIL_INSTALL: AtomicBool = AtomicBool::new(false);

/// The answer `arm` gives after waiting for the hooks' thread: NEO acts only when the person's hand is really watched.
pub fn armed_answer(state: u8) -> Result<(), String> {
    match state {
        1 => Ok(()),
        2 => Err("NEO could not watch your mouse and keyboard (Windows refused the hook), so it does not act: nothing was done".to_string()),
        _ => Err("NEO could not start watching your mouse and keyboard in time, so it does not act: nothing was done".to_string()),
    }
}

#[cfg(windows)]
pub use imp::{arm, disarm};

#[cfg(not(windows))]
pub fn arm() -> Result<(), String> {
    Ok(())
}
#[cfg(not(windows))]
pub fn disarm() {}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::sync::atomic::AtomicU32;
    use std::sync::Mutex;
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    const ARM: u32 = WM_APP + 41;
    const DISARM: u32 = WM_APP + 42;
    /// With no step of NEO for this long, its run is over: the hooks leave by themselves.
    const IDLE_MS: u64 = 90_000;
    static THREAD: AtomicU32 = AtomicU32::new(0);
    static ARMED: AtomicBool = AtomicBool::new(false);
    static LAST_STEP: Mutex<Option<std::time::Instant>> = Mutex::new(None);
    // (where the pointer last was, by anyone's move; how far the PERSON has moved it since the run started)
    static LAST: Mutex<(Option<(i64, i64)>, i64)> = Mutex::new((None, 0));

    pub fn rebase() {
        if let Ok(mut b) = LAST.lock() {
            *b = (None, 0);
        }
    }

    unsafe extern "system" fn mouse(code: i32, w: WPARAM, l: LPARAM) -> LRESULT {
        if code >= 0 {
            let m = &*(l as *const MSLLHOOKSTRUCT);
            let person = m.dwExtraInfo != NEO_MARK;
            if w as u32 == WM_MOUSEMOVE {
                let at = (i64::from(m.pt.x), i64::from(m.pt.y));
                if let Ok(mut b) = LAST.lock() {
                    if let (Some(from), true) = (b.0, person) {
                        let (t, over) = travel(b.1, from, at);
                        b.1 = t;
                        if over {
                            take(1);
                        }
                    }
                    b.0 = Some(at);
                }
            }
            if person {
                match w as u32 {
                    WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN | WM_XBUTTONDOWN | WM_MOUSEWHEEL | WM_MOUSEHWHEEL => take(2),
                    _ => {}
                }
            }
        }
        CallNextHookEx(std::ptr::null_mut(), code, w, l)
    }

    unsafe extern "system" fn keyboard(code: i32, w: WPARAM, l: LPARAM) -> LRESULT {
        if code >= 0 {
            let k = &*(l as *const KBDLLHOOKSTRUCT);
            if k.dwExtraInfo != NEO_MARK && matches!(w as u32, WM_KEYDOWN | WM_SYSKEYDOWN) {
                take(3);
            }
        }
        CallNextHookEx(std::ptr::null_mut(), code, w, l)
    }

    fn thread() -> u32 {
        let id = THREAD.load(Ordering::SeqCst);
        if id != 0 {
            return id;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = std::thread::Builder::new().name("neo-pc-guard".into()).spawn(move || unsafe {
            let mut msg: MSG = std::mem::zeroed();
            PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_NOREMOVE); // this thread has a message queue now
            let _ = tx.send(GetCurrentThreadId());
            let (mut hm, mut hk): (HHOOK, HHOOK) = (std::ptr::null_mut(), std::ptr::null_mut());
            SetTimer(std::ptr::null_mut(), 0, 5_000, None);              // a WM_TIMER to this thread every 5 s: is NEO still at work?
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                let idle = msg.message == WM_TIMER
                    && LAST_STEP.lock().ok().and_then(|t| *t).map(|t| t.elapsed().as_millis() as u64 > IDLE_MS).unwrap_or(true);
                if idle && !hm.is_null() {
                    msg.message = DISARM;
                }
                match msg.message {
                    ARM if hm.is_null() => {
                        let inst = GetModuleHandleW(std::ptr::null());
                        if !FAIL_INSTALL.load(Ordering::SeqCst) {
                            hm = SetWindowsHookExW(WH_MOUSE_LL, Some(mouse), inst, 0);
                            hk = SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard), inst, 0);
                        }
                        if hm.is_null() || hk.is_null() {          // both or none: half a watch is no watch
                            if !hm.is_null() {
                                UnhookWindowsHookEx(hm);
                            }
                            if !hk.is_null() {
                                UnhookWindowsHookEx(hk);
                            }
                            hm = std::ptr::null_mut();
                            hk = std::ptr::null_mut();
                            ARMED.store(false, Ordering::SeqCst);
                            HOOKED.store(2, Ordering::SeqCst);
                        } else {
                            HOOKED.store(1, Ordering::SeqCst);
                        }
                    }
                    DISARM if !hm.is_null() => {
                        UnhookWindowsHookEx(hm);
                        UnhookWindowsHookEx(hk);
                        hm = std::ptr::null_mut();
                        hk = std::ptr::null_mut();
                        HOOKED.store(0, Ordering::SeqCst);
                        ARMED.store(false, Ordering::SeqCst);
                    }
                    _ => {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }
            }
        });
        let id = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap_or(0);
        if id != 0 {
            THREAD.store(id, Ordering::SeqCst);
        }
        id
    }

    /// NEO is at work (one of its steps): the person's input is watched until NEO has been still for a while, or `disarm`.
    /// 21-dic: it waits (up to 1.5 s) until the hooks' thread says both hooks are in place; if they are not, NEO must not act.
    pub fn arm() -> Result<(), String> {
        if let Ok(mut t) = LAST_STEP.lock() {
            *t = Some(std::time::Instant::now());
        }
        if ARMED.swap(true, Ordering::SeqCst) {
            if HOOKED.load(Ordering::SeqCst) == 1 {
                return Ok(());
            }
        } else {
            HOOKED.store(0, Ordering::SeqCst);
            let id = thread();
            if id == 0 || unsafe { PostThreadMessageW(id, ARM, 0, 0) } == 0 {
                ARMED.store(false, Ordering::SeqCst);
                return armed_answer(2);
            }
        }
        let until = std::time::Instant::now() + std::time::Duration::from_millis(1500);
        loop {
            let h = HOOKED.load(Ordering::SeqCst);
            if h != 0 || std::time::Instant::now() >= until {
                if h != 1 {
                    ARMED.store(false, Ordering::SeqCst);
                }
                return armed_answer(h);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// NEO stopped working: the hooks leave.
    pub fn disarm() {
        let id = THREAD.load(Ordering::SeqCst);
        if id != 0 && ARMED.load(Ordering::SeqCst) {
            unsafe { PostThreadMessageW(id, DISARM, 0, 0) };
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn rebase() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_nudge_is_not_a_takeover_and_a_new_run_starts_clean() {
        assert_eq!(travel(0, (100, 100), (110, 100)), (10, false));
        assert_eq!(travel(10, (110, 100), (110, 120)), (30, true));    // small moves add up
        take(2);
        assert_eq!(taken(), Some("Stopped by the person: they clicked"));
        take(3);
        assert_eq!(taken(), Some("Stopped by the person: they clicked")); // the first reason stays
        reset();
        assert_eq!(taken(), None);
    }

    #[test]
    fn only_hooks_really_in_place_let_neo_act() {
        assert!(armed_answer(1).is_ok());
        assert!(armed_answer(2).unwrap_err().contains("nothing was done"));
        assert!(armed_answer(0).is_err());              // not confirmed in time is no watch either
    }
}
