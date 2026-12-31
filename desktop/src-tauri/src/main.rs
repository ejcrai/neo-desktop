// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let mut words = std::env::args().skip(1);
    if words.next().as_deref() == Some(neo_desktop_lib::jail::FLAG) {
        std::process::exit(neo_desktop_lib::jail::child_main(&words.next().unwrap_or_default()));
    }
    neo_desktop_lib::run()
}
