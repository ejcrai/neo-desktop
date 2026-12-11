fn main() {
    // Ola 2 · guarda de publicación: NEO_BROWSER_TEST_FIXTURES=1 (que permite abrir páginas de prueba en 127.0.0.1) solo puede entrar
    // en el binario de PRUEBAS local, compilado en C:\build\neo-tauri-target. En CI (publicación) o en cualquier otra carpeta, la
    // compilación se detiene con un error: un binario publicado nunca lleva ese permiso.
    println!("cargo:rerun-if-env-changed=NEO_BROWSER_TEST_FIXTURES");
    println!("cargo:rerun-if-env-changed=CI");
    if std::env::var("NEO_BROWSER_TEST_FIXTURES").ok().as_deref() == Some("1") {
        let out = std::env::var("OUT_DIR").unwrap_or_default().to_lowercase().replace('/', "\\");
        let ci = std::env::var("CI").is_ok() || std::env::var("GITHUB_ACTIONS").is_ok();
        if ci || !out.starts_with("c:\\build\\neo-tauri-target") {
            panic!("NEO_BROWSER_TEST_FIXTURES=1 solo se permite en el binario de pruebas local (C:\\build\\neo-tauri-target), nunca en una publicacion");
        }
    }
    tauri_build::build()
}
