// F34 · reading the controls of the window in front (Windows UI Automation): names, kinds and places, so a model can aim at a control by
// what it is, not only by what it looks like. Read-only: nothing is pressed here. Physical pixels of the screen (the thread is per-monitor
// DPI aware v2 while it reads), and with `scale` the same space as the screenshot NEO sent.

/// The kind of a UI Automation control type id, in words a model reads (None: a kind NEO does not list).
pub fn kind(id: i32) -> Option<&'static str> {
    Some(match id {
        50000 => "button",
        50002 => "checkbox",
        50003 => "combobox",
        50004 => "edit",
        50005 => "hyperlink",
        50006 => "image",
        50007 => "listitem",
        50008 => "list",
        50009 => "menu",
        50011 => "menuitem",
        50013 => "radiobutton",
        50015 => "slider",
        50016 => "spinner",
        50018 => "tab",
        50019 => "tabitem",
        50020 => "text",
        50023 => "tree",
        50024 => "treeitem",
        50025 => "custom",
        50026 => "group",
        50028 => "datagrid",
        50029 => "dataitem",
        50030 => "document",
        50031 => "splitbutton",
        50032 => "window",
        50033 => "pane",
        50036 => "table",
        _ => return None,
    })
}

/// Whether a control is worth telling: one a person presses or types into, or a text with a name (what the screen says).
pub fn worth(kind: &str, name: &str) -> bool {
    match kind {
        "pane" | "group" | "custom" | "window" | "image" => !name.trim().is_empty() && kind != "pane",
        "text" | "document" => !name.trim().is_empty(),
        _ => true,
    }
}

#[cfg(windows)]
pub fn read(screen: (i32, i32, i32, i32), scale: f64, limit: usize) -> Result<serde_json::Value, String> {
    use serde_json::json;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};
    use windows::Win32::UI::Accessibility::*;
    use windows::Win32::Foundation::POINT;
    use windows::Win32::UI::WindowsAndMessaging::{GetAncestor, GetForegroundWindow, GetWindowTextW, WindowFromPoint, GA_ROOT};
    let (left, top, sw, sh) = screen;
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED); // already initialised on this thread is fine
        let uia: IUIAutomation = CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).map_err(|e| format!("UI Automation: {e}"))?;
        let hwnd: HWND = GetForegroundWindow();
        if hwnd.0.is_null() {
            return Err("no window is in front".into());
        }
        let mut title = [0u16; 256];
        let n = GetWindowTextW(hwnd, &mut title);
        let title = String::from_utf16_lossy(&title[..n.max(0) as usize]);
        let root = uia.ElementFromHandle(hwnd).map_err(|e| format!("UI Automation: {e}"))?;
        let req = uia.CreateCacheRequest().map_err(|e| e.to_string())?;
        for p in [UIA_NamePropertyId, UIA_ControlTypePropertyId, UIA_BoundingRectanglePropertyId, UIA_IsEnabledPropertyId,
                  UIA_IsOffscreenPropertyId, UIA_AutomationIdPropertyId] {
            req.AddProperty(p).map_err(|e| e.to_string())?;
        }
        let cond = uia.ControlViewCondition().map_err(|e| e.to_string())?;
        let all = root.FindAllBuildCache(TreeScope_Descendants, &cond, &req).map_err(|e| format!("UI Automation: {e}"))?;
        let total = all.Length().unwrap_or(0);
        let mut out = Vec::new();
        for i in 0..total {
            if out.len() >= limit {
                break;
            }
            let Ok(e) = all.GetElement(i) else { continue };
            let Some(k) = e.CachedControlType().ok().and_then(|t| kind(t.0)) else { continue };
            let name = e.CachedName().map(|b| b.to_string()).unwrap_or_default();
            if !worth(k, &name) || e.CachedIsOffscreen().map(|b| b.as_bool()).unwrap_or(true) {
                continue;
            }
            let Ok(r) = e.CachedBoundingRectangle() else { continue };
            let (w, h) = (r.right - r.left, r.bottom - r.top);
            if w <= 0 || h <= 0 {
                continue;
            }
            let (cx, cy) = (r.left + w / 2 - left, r.top + h / 2 - top);   // the place NEO clicks: the main screen's own pixels
            if cx < 0 || cy < 0 || cx >= sw || cy >= sh {
                continue;                                    // on another monitor: NEO works on the main one
            }
            // another window over its center (a video, a notice): pressing there would hit that window, not this control
            let over = WindowFromPoint(POINT { x: r.left + w / 2, y: r.top + h / 2 });
            let covered = !over.0.is_null() && GetAncestor(over, GA_ROOT) != GetAncestor(hwnd, GA_ROOT);
            let s = |v: i32| (f64::from(v) * scale).round() as i64;
            out.push(json!({
                "name": name.chars().take(80).collect::<String>(), "kind": k,
                "id": e.CachedAutomationId().map(|b| b.to_string()).unwrap_or_default().chars().take(60).collect::<String>(),
                "x": s(cx), "y": s(cy), "w": s(w), "h": s(h),
                "enabled": e.CachedIsEnabled().map(|b| b.as_bool()).unwrap_or(true), "covered": covered,
            }));
        }
        Ok(json!({ "ok": true, "window": title, "controls": out, "more": (total as usize).saturating_sub(out.len()) > 0 && out.len() >= limit }))
    }
}

#[cfg(not(windows))]
pub fn read(_screen: (i32, i32, i32, i32), _scale: f64, _limit: usize) -> Result<serde_json::Value, String> {
    Err("reading controls works on Windows only for now".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_and_what_is_worth_telling() {
        assert_eq!(kind(50000), Some("button"));
        assert_eq!(kind(50004), Some("edit"));
        assert_eq!(kind(49999), None);
        assert!(worth("button", ""));
        assert!(!worth("pane", "Main"));
        assert!(!worth("text", " "));
        assert!(worth("text", "Display is 54"));
    }
}
