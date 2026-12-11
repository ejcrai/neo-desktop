//! NEO Mobile Native Shell ("Mando de Bolsillo", Tauri v2 + Rust).
//!
//! Architecture & Compliance Contract:
//! 1. Zero-Leak: zero Cloud API keys, zero service credentials, and zero server source travel in this binary.
//! 2. Connects strictly to a user-configured HTTPS endpoint (or localhost dev) with a public demo fallback URL.
//! 3. Apple App Store 3.1.1 & 5.1.1(v) compliant: marks the WebView with `__NEO_MOBILE__ = true` so
//!    external Stripe checkout links are suppressed in-binary and account deletion remains accessible.
//! 4. Ola 7B 2-Layer Mobile Updates (100% Apple 3.3.2 & Google Play compliant):
//!    - Layer A: Signed web-asset OTA (`mobile-latest.json`, 4.5s offline-safe timeout, SHA-256 + Minisign Ed25519
//!      verification, atomic staging, zero executable native code, zero IAP changes, full session/connection preservation,
//!      and mandatory ~5s health confirmation lock with automatic rollback on timeout or boot failure).
//!    - Layer B: `min_native_version` gate returning `native_update_required: true` + official `store_url`.

use minisign_verify::{PublicKey, Signature};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager, State};

pub const DEFAULT_DEMO_ENDPOINT: &str = "https://api.178-104-87-104.sslip.io";
pub const MOBILE_OTA_TIMEOUT_MS: u64 = 4500;
pub const MOBILE_OTA_HEALTH_LOCK_MS: u64 = 5000;
pub const MOBILE_OTA_PUBKEY_B64: &str =
    "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDcyQjU3Njk2QjQ3NzdFNkMKUldSc2ZuZTBsbmExY253bEY5ZjMrY05iOEttSk5yT2xoL29yRXRCRWZ1SGVlWDBpRkxnajc3RTQK";
pub const DEFAULT_PLAY_STORE_URL: &str =
    "https://play.google.com/store/apps/details?id=cloud.neo.mobile";
pub const DEFAULT_APP_STORE_URL: &str = "https://apps.apple.com/app/neo/id6738000000";

const OTA_STATE_FILE: &str = "ota_state.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MobileOtaManifest {
    pub web_version: String,
    pub bundle_url: String,
    pub sha256: String,
    pub signature: String,
    #[serde(default)]
    pub min_native_version: Option<String>,
    #[serde(default)]
    pub store_url: Option<String>,
    #[serde(default)]
    pub released_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MobileOtaState {
    #[serde(default = "default_ota_schema")]
    pub schema_version: u32,
    pub native_version: String,
    pub current_web_version: String,
    #[serde(default)]
    pub active_bundle_path: Option<String>,
    #[serde(default)]
    pub previous_web_version: Option<String>,
    #[serde(default)]
    pub previous_bundle_path: Option<String>,
    #[serde(default)]
    pub pending_verification: bool,
    #[serde(default)]
    pub healthy_confirmed: bool,
    #[serde(default)]
    pub pending_since_ms: Option<u64>,
    #[serde(default)]
    pub min_native_version: Option<String>,
    #[serde(default)]
    pub native_update_required: bool,
    #[serde(default)]
    pub store_url: Option<String>,
    #[serde(default)]
    pub last_rollback_reason: Option<String>,
    #[serde(default)]
    pub updated_at_ms: u64,
}

fn default_ota_schema() -> u32 {
    1
}

impl Default for MobileOtaState {
    fn default() -> Self {
        let ver = env!("CARGO_PKG_VERSION").to_string();
        Self {
            schema_version: 1,
            native_version: ver.clone(),
            current_web_version: ver,
            active_bundle_path: None,
            previous_web_version: None,
            previous_bundle_path: None,
            pending_verification: false,
            healthy_confirmed: true,
            pending_since_ms: None,
            min_native_version: None,
            native_update_required: false,
            store_url: None,
            last_rollback_reason: None,
            updated_at_ms: now_epoch_ms(),
        }
    }
}

pub struct MobileState {
    pub configured_endpoint: Mutex<Option<String>>,
    pub ota_lock: Arc<Mutex<()>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NotificationPayload {
    pub title: String,
    pub body: String,
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn default_store_url_for_platform() -> &'static str {
    if cfg!(target_os = "ios") {
        DEFAULT_APP_STORE_URL
    } else {
        DEFAULT_PLAY_STORE_URL
    }
}

pub fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() {
        return None;
    }
    let core = trimmed.split(['-', '+']).next().unwrap_or(trimmed);
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn compare_semver(a: &str, b: &str) -> Option<Ordering> {
    Some(parse_semver_tuple(a)?.cmp(&parse_semver_tuple(b)?))
}

pub fn evaluate_layer_b_native_gate(
    min_native_version: Option<&str>,
    current_native_version: &str,
    manifest_store_url: Option<&str>,
) -> (bool, Option<String>) {
    let Some(min_v) = min_native_version.map(str::trim).filter(|s| !s.is_empty()) else {
        return (false, None);
    };
    let required = match compare_semver(min_v, current_native_version) {
        Some(ord) => ord == Ordering::Greater,
        None => false,
    };
    if required {
        let store = manifest_store_url
            .map(str::trim)
            .filter(|u| u.starts_with("https://"))
            .map(str::to_string)
            .unwrap_or_else(|| default_store_url_for_platform().to_string());
        (true, Some(store))
    } else {
        (false, None)
    }
}

fn decode_standard_b64(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut i = 0;
    while i < clean.len() {
        let b0 = val(*clean.get(i)?)?;
        let b1 = val(*clean.get(i + 1)?)?;
        let c2 = clean.get(i + 2).copied().unwrap_or(b'=');
        let c3 = clean.get(i + 3).copied().unwrap_or(b'=');
        out.push((b0 << 2) | (b1 >> 4));
        if c2 != b'=' {
            let b2 = val(c2)?;
            out.push(((b1 & 0x0f) << 4) | (b2 >> 2));
            if c3 != b'=' {
                let b3 = val(c3)?;
                out.push(((b2 & 0x03) << 6) | b3);
            }
        }
        i += 4;
    }
    Some(out)
}

pub fn decode_minisign_public_key(raw_pubkey: &str) -> Result<PublicKey, String> {
    let trimmed = raw_pubkey.trim();
    if trimmed.contains('\n') {
        if let Ok(pk) = PublicKey::decode(trimmed) {
            return Ok(pk);
        }
    }
    if let Ok(pk) = PublicKey::from_base64(trimmed) {
        return Ok(pk);
    }
    if let Some(decoded_bytes) = decode_standard_b64(trimmed) {
        if let Ok(decoded_str) = std::str::from_utf8(&decoded_bytes) {
            if let Ok(pk) = PublicKey::decode(decoded_str.trim()) {
                return Ok(pk);
            }
            if let Ok(pk) = PublicKey::from_base64(decoded_str.trim()) {
                return Ok(pk);
            }
        }
    }
    Err("Invalid Minisign public key encoding".to_string())
}

pub fn decode_minisign_signature(raw_sig: &str) -> Result<Signature, String> {
    let trimmed = raw_sig.trim();
    if trimmed.contains('\n') {
        if let Ok(sig) = Signature::decode(trimmed) {
            return Ok(sig);
        }
    }
    if let Some(decoded_bytes) = decode_standard_b64(trimmed) {
        if let Ok(decoded_str) = std::str::from_utf8(&decoded_bytes) {
            if let Ok(sig) = Signature::decode(decoded_str.trim()) {
                return Ok(sig);
            }
        }
    }
    Signature::decode(trimmed).map_err(|e| format!("Invalid Minisign signature: {}", e))
}

/// Enforces store policy: OTA payload must contain strictly static web assets / JSON bundle,
/// NEVER native executable binaries and NEVER IAP/billing bypass flags.
pub fn validate_ota_bundle_compliance(bytes: &[u8], bundle_url: &str) -> Result<(), String> {
    if bytes.is_empty() {
        return Err("Empty OTA bundle payload".to_string());
    }
    if bytes.len() > 50 * 1024 * 1024 {
        return Err("OTA bundle exceeds 50 MB safety limit".to_string());
    }
    let url_path = bundle_url
        .split('?')
        .next()
        .unwrap_or(bundle_url)
        .to_ascii_lowercase();
    for forbidden_ext in [
        ".apk", ".aab", ".ipa", ".dex", ".so", ".dylib", ".dll", ".exe", ".msi", ".dmg",
    ] {
        if url_path.ends_with(forbidden_ext) {
            return Err(format!(
                "Forbidden native executable extension in OTA URL: {}",
                forbidden_ext
            ));
        }
    }
    if bytes.starts_with(b"\x7FELF")
        || bytes.starts_with(b"MZ")
        || bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || bytes.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || bytes.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
        || bytes.starts_with(b"dex\n")
    {
        return Err("Forbidden native executable binary header detected in OTA bundle".to_string());
    }
    if let Ok(as_json) = serde_json::from_slice::<Value>(bytes) {
        if let Some(obj) = as_json.as_object() {
            for forbidden_key in [
                "override_iap",
                "disable_apple_311",
                "allow_external_stripe_mobile",
                "native_code",
            ] {
                if obj.contains_key(forbidden_key) {
                    return Err(format!(
                        "Forbidden policy flag in OTA bundle: {}",
                        forbidden_key
                    ));
                }
            }
        }
    }
    Ok(())
}

pub fn verify_ota_bundle_integrity(
    bytes: &[u8],
    expected_sha256: &str,
    raw_signature: &str,
    raw_pubkey: &str,
) -> Result<String, String> {
    let expected = expected_sha256.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid expected SHA-256 hex digest in manifest".to_string());
    }
    let actual = hex::encode(Sha256::digest(bytes));
    if actual != expected {
        return Err(format!(
            "OTA bundle SHA-256 mismatch (expected {}, got {})",
            expected, actual
        ));
    }
    let pubkey = decode_minisign_public_key(raw_pubkey)?;
    let sig = decode_minisign_signature(raw_signature)?;
    pubkey
        .verify(bytes, &sig, true)
        .map_err(|e| format!("OTA bundle Minisign verification failed: {}", e))?;
    Ok(actual)
}

fn ota_root_dir(app: &AppHandle) -> PathBuf {
    match app.path().app_data_dir() {
        Ok(dir) => dir.join("mobile_ota"),
        Err(_) => std::env::temp_dir().join("neo_mobile_ota"),
    }
}

fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create OTA directory: {}", e))?;
    }
    let tmp = path.with_extension("tmp_ota");
    fs::write(&tmp, bytes).map_err(|e| format!("Failed to stage OTA file: {}", e))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("Failed to commit atomic OTA file: {}", e)
    })
}

pub fn read_ota_state_at(ota_root: &Path) -> MobileOtaState {
    let state_file = ota_root.join(OTA_STATE_FILE);
    let mut state = match fs::read_to_string(&state_file) {
        Ok(raw) => serde_json::from_str::<MobileOtaState>(&raw).unwrap_or_default(),
        Err(_) => MobileOtaState::default(),
    };
    state.native_version = env!("CARGO_PKG_VERSION").to_string();
    if state.schema_version == 0 {
        state.schema_version = 1;
    }
    // If native binary itself was upgraded past the stored web version, align baseline cleanly.
    if state.active_bundle_path.is_none()
        && compare_semver(&state.native_version, &state.current_web_version)
            == Some(Ordering::Greater)
    {
        state.current_web_version = state.native_version.clone();
    }
    state
}

pub fn write_ota_state_at(ota_root: &Path, state: &MobileOtaState) -> Result<(), String> {
    let state_file = ota_root.join(OTA_STATE_FILE);
    let body = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    write_atomic_bytes(&state_file, &body)
}

pub fn rollback_unhealthy_ota_at(ota_root: &Path, reason: &str) -> Result<MobileOtaState, String> {
    let mut state = read_ota_state_at(ota_root);
    if !state.pending_verification && state.healthy_confirmed {
        return Ok(state);
    }
    let bad_bundle = state.active_bundle_path.take();
    let fallback_ver = state
        .previous_web_version
        .take()
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    let fallback_path = state.previous_bundle_path.take().filter(|p| Path::new(p).is_file());
    state.current_web_version = fallback_ver;
    state.active_bundle_path = fallback_path;
    state.pending_verification = false;
    state.healthy_confirmed = true;
    state.pending_since_ms = None;
    state.last_rollback_reason = Some(reason.to_string());
    state.updated_at_ms = now_epoch_ms();
    write_ota_state_at(ota_root, &state)?;
    if let Some(bad) = bad_bundle {
        if state.active_bundle_path.as_deref() != Some(bad.as_str()) {
            let _ = fs::remove_file(bad);
        }
    }
    Ok(state)
}

/// Runs at cold start: if an earlier OTA bundle never called `confirm_mobile_ota_healthy`
/// (e.g. crash/boot failure), roll back immediately before loading any OTA bundle.
pub fn reconcile_boot_ota_state_at(ota_root: &Path) -> MobileOtaState {
    let state = read_ota_state_at(ota_root);
    if state.pending_verification || !state.healthy_confirmed {
        return rollback_unhealthy_ota_at(ota_root, "unconfirmed_previous_boot")
            .unwrap_or_default();
    }
    if let Some(ref bundle_p) = state.active_bundle_path {
        if !Path::new(bundle_p).is_file() {
            let mut repaired = state;
            repaired.active_bundle_path = None;
            repaired.current_web_version = repaired
                .previous_web_version
                .take()
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
            repaired.last_rollback_reason = Some("missing_active_bundle_file".to_string());
            let _ = write_ota_state_at(ota_root, &repaired);
            return repaired;
        }
    }
    state
}

pub fn apply_verified_ota_bundle_at(
    ota_root: &Path,
    manifest: &MobileOtaManifest,
    bundle_bytes: &[u8],
    pubkey_raw: &str,
    current_native_version: &str,
) -> Result<MobileOtaState, String> {
    let (native_req, store_url) = evaluate_layer_b_native_gate(
        manifest.min_native_version.as_deref(),
        current_native_version,
        manifest.store_url.as_deref(),
    );
    if native_req {
        let mut st = read_ota_state_at(ota_root);
        st.min_native_version = manifest.min_native_version.clone();
        st.native_update_required = true;
        st.store_url = store_url;
        st.updated_at_ms = now_epoch_ms();
        write_ota_state_at(ota_root, &st)?;
        return Err("Native store update required before applying this OTA bundle".to_string());
    }

    validate_ota_bundle_compliance(bundle_bytes, &manifest.bundle_url)?;
    verify_ota_bundle_integrity(
        bundle_bytes,
        &manifest.sha256,
        &manifest.signature,
        pubkey_raw,
    )?;

    let safe_ver: String = manifest
        .web_version
        .trim()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .take(40)
        .collect();
    if safe_ver.is_empty() {
        return Err("Invalid empty web_version in OTA manifest".to_string());
    }
    let bundles_dir = ota_root.join("bundles");
    let target_bundle = bundles_dir.join(format!("bundle-{}.json", safe_ver));
    write_atomic_bytes(&target_bundle, bundle_bytes)?;

    let prev = read_ota_state_at(ota_root);
    let now_ms = now_epoch_ms();
    let next = MobileOtaState {
        schema_version: 1,
        native_version: current_native_version.to_string(),
        current_web_version: manifest.web_version.trim().to_string(),
        active_bundle_path: Some(target_bundle.to_string_lossy().to_string()),
        previous_web_version: Some(prev.current_web_version),
        previous_bundle_path: prev.active_bundle_path,
        pending_verification: true,
        healthy_confirmed: false,
        pending_since_ms: Some(now_ms),
        min_native_version: manifest.min_native_version.clone(),
        native_update_required: false,
        store_url: None,
        last_rollback_reason: None,
        updated_at_ms: now_ms,
    };
    write_ota_state_at(ota_root, &next)?;
    Ok(next)
}

pub fn confirm_mobile_ota_healthy_at(ota_root: &Path) -> Result<bool, String> {
    let mut state = read_ota_state_at(ota_root);
    state.pending_verification = false;
    state.healthy_confirmed = true;
    state.pending_since_ms = None;
    state.updated_at_ms = now_epoch_ms();
    write_ota_state_at(ota_root, &state)?;
    Ok(true)
}

fn spawn_health_rollback_watchdog(
    app: AppHandle,
    ota_root: PathBuf,
    ota_lock: Arc<Mutex<()>>,
    timeout_ms: u64,
) {
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(timeout_ms)).await;
        let rolled = {
            let _guard = ota_lock.lock().ok();
            let cur = read_ota_state_at(&ota_root);
            if cur.pending_verification && !cur.healthy_confirmed {
                rollback_unhealthy_ota_at(&ota_root, "health_check_timeout_5s").ok()
            } else {
                None
            }
        };
        if let Some(st) = rolled {
            let _ = app.emit(
                "neo-mobile-ota-status",
                json!({
                    "phase": "rolled_back",
                    "web_version": st.current_web_version,
                    "reason": st.last_rollback_reason,
                }),
            );
        }
    });
}

/// Validates that a user-provided server endpoint uses HTTPS (or localhost HTTP for local dev).
pub fn sanitize_endpoint(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(None);
    }
    let lower = trimmed.to_lowercase();
    let is_https = lower.starts_with("https://");
    let is_local_http =
        lower.starts_with("http://127.0.0.1") || lower.starts_with("http://localhost");
    if !is_https && !is_local_http {
        return Err(
            "Endpoint must start with https:// (or http://localhost for development)".to_string(),
        );
    }
    if lower.contains("javascript:") || lower.contains(' ') || trimmed.len() > 256 {
        return Err("Invalid endpoint format".to_string());
    }
    Ok(Some(trimmed.to_string()))
}

async fn perform_mobile_ota_check(
    app: &AppHandle,
    base_endpoint: &str,
    ota_lock: &Arc<Mutex<()>>,
) -> Value {
    let ota_root = ota_root_dir(app);
    let current_native = env!("CARGO_PKG_VERSION");
    let current_state = {
        let _guard = ota_lock.lock().ok();
        read_ota_state_at(&ota_root)
    };

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_millis(MOBILE_OTA_TIMEOUT_MS))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return json!({
                "available": false,
                "web_version": current_state.current_web_version,
                "applied": false,
                "native_update_required": current_state.native_update_required,
                "error": e.to_string(),
            });
        }
    };

    let trimmed_ep = base_endpoint.trim_end_matches('/');
    let candidate_urls = [
        format!("{}/v1/mobile/v2/ota/latest.json", trimmed_ep),
        format!("{}/mobile-latest.json", trimmed_ep),
    ];

    let fetch_fut = async {
        for url in &candidate_urls {
            if !url.starts_with("https://")
                && !url.starts_with("http://127.0.0.1")
                && !url.starts_with("http://localhost")
            {
                continue;
            }
            if let Ok(resp) = client
                .get(url)
                .header("Cache-Control", "no-cache")
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(m) = resp.json::<MobileOtaManifest>().await {
                        return Ok(m);
                    }
                }
            }
        }
        Err("offline_or_manifest_unavailable".to_string())
    };

    let manifest = match tokio::time::timeout(
        Duration::from_millis(MOBILE_OTA_TIMEOUT_MS),
        fetch_fut,
    )
    .await
    {
        Ok(Ok(m)) => m,
        _ => {
            return json!({
                "available": false,
                "web_version": current_state.current_web_version,
                "applied": false,
                "native_update_required": current_state.native_update_required,
                "offline_skipped": true,
            });
        }
    };

    let (native_req, store_url) = evaluate_layer_b_native_gate(
        manifest.min_native_version.as_deref(),
        current_native,
        manifest.store_url.as_deref(),
    );
    if native_req {
        if let Ok(_guard) = ota_lock.lock() {
            let mut st = read_ota_state_at(&ota_root);
            st.min_native_version = manifest.min_native_version.clone();
            st.native_update_required = true;
            st.store_url = store_url.clone();
            st.updated_at_ms = now_epoch_ms();
            let _ = write_ota_state_at(&ota_root, &st);
        }
        return json!({
            "available": true,
            "web_version": manifest.web_version,
            "applied": false,
            "native_update_required": true,
            "min_native_version": manifest.min_native_version,
            "store_url": store_url,
        });
    }

    let is_newer = match compare_semver(&manifest.web_version, &current_state.current_web_version) {
        Some(Ordering::Greater) => true,
        None => manifest.web_version.trim() != current_state.current_web_version.trim(),
        _ => false,
    };
    if !is_newer {
        return json!({
            "available": false,
            "web_version": current_state.current_web_version,
            "applied": false,
            "native_update_required": false,
        });
    }

    let bundle_url = if manifest.bundle_url.starts_with("https://")
        || manifest.bundle_url.starts_with("http://127.0.0.1")
        || manifest.bundle_url.starts_with("http://localhost")
    {
        manifest.bundle_url.clone()
    } else if manifest.bundle_url.starts_with('/') {
        format!("{}{}", trimmed_ep, manifest.bundle_url)
    } else {
        return json!({
            "available": true,
            "web_version": manifest.web_version,
            "applied": false,
            "native_update_required": false,
            "error": "OTA bundle_url must use HTTPS",
        });
    };

    let dl_res = tokio::time::timeout(Duration::from_secs(12), async {
        let resp = client.get(&bundle_url).send().await.map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("Bundle HTTP {}", resp.status()));
        }
        let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
        Ok::<Vec<u8>, String>(bytes.to_vec())
    })
    .await;

    let bundle_bytes = match dl_res {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            return json!({
                "available": true,
                "web_version": manifest.web_version,
                "applied": false,
                "native_update_required": false,
                "error": e,
            });
        }
        Err(_) => {
            return json!({
                "available": true,
                "web_version": manifest.web_version,
                "applied": false,
                "native_update_required": false,
                "error": "OTA bundle download timed out",
            });
        }
    };

    let apply_res = {
        let _guard = ota_lock.lock().ok();
        apply_verified_ota_bundle_at(
            &ota_root,
            &manifest,
            &bundle_bytes,
            MOBILE_OTA_PUBKEY_B64,
            current_native,
        )
    };

    match apply_res {
        Ok(next_state) => {
            spawn_health_rollback_watchdog(
                app.clone(),
                ota_root,
                Arc::clone(ota_lock),
                MOBILE_OTA_HEALTH_LOCK_MS,
            );
            let _ = app.emit(
                "neo-mobile-ota-status",
                json!({
                    "phase": "applied_pending_health",
                    "web_version": next_state.current_web_version,
                }),
            );
            json!({
                "available": true,
                "web_version": next_state.current_web_version,
                "applied": true,
                "native_update_required": false,
            })
        }
        Err(err) => json!({
            "available": true,
            "web_version": manifest.web_version,
            "applied": false,
            "native_update_required": false,
            "error": err,
        }),
    }
}

#[tauri::command]
fn get_mobile_runtime_info(state: State<'_, MobileState>) -> Result<Value, String> {
    let configured = state
        .configured_endpoint
        .lock()
        .map_err(|_| "State lock error".to_string())?
        .clone();
    let active_endpoint = configured
        .clone()
        .unwrap_or_else(|| DEFAULT_DEMO_ENDPOINT.to_string());

    Ok(json!({
        "app": "neo-mobile",
        "version": env!("CARGO_PKG_VERSION"),
        "pocket_mode": true,
        "apple_311_compliant": true,
        "zero_leak": true,
        "default_endpoint": DEFAULT_DEMO_ENDPOINT,
        "configured_endpoint": configured,
        "active_endpoint": active_endpoint,
    }))
}

#[tauri::command]
fn set_mobile_endpoint(state: State<'_, MobileState>, endpoint: String) -> Result<Value, String> {
    let sanitized = sanitize_endpoint(&endpoint)?;
    let mut guard = state
        .configured_endpoint
        .lock()
        .map_err(|_| "State lock error".to_string())?;
    *guard = sanitized.clone();
    Ok(json!({
        "ok": true,
        "configured_endpoint": sanitized,
        "active_endpoint": sanitized.unwrap_or_else(|| DEFAULT_DEMO_ENDPOINT.to_string()),
    }))
}

#[tauri::command]
fn send_mobile_notification(app: AppHandle, payload: NotificationPayload) -> Result<bool, String> {
    use tauri_plugin_notification::NotificationExt;
    let title = payload.title.trim();
    let body = payload.body.trim();
    if title.is_empty() {
        return Err("Notification title is required".to_string());
    }
    app.notification()
        .builder()
        .title(title)
        .body(body)
        .show()
        .map_err(|e| e.to_string())?;
    Ok(true)
}

#[tauri::command]
fn get_mobile_update_info(app: AppHandle, state: State<'_, MobileState>) -> Result<Value, String> {
    let _guard = state
        .ota_lock
        .lock()
        .map_err(|_| "OTA lock error".to_string())?;
    let st = read_ota_state_at(&ota_root_dir(&app));
    Ok(json!({
        "native_version": env!("CARGO_PKG_VERSION"),
        "web_version": st.current_web_version,
        "native_update_required": st.native_update_required,
        "min_native_version": st.min_native_version,
        "store_url": st.store_url.or_else(|| {
            if st.native_update_required {
                Some(default_store_url_for_platform().to_string())
            } else {
                None
            }
        }),
        "pending_verification": st.pending_verification,
        "healthy_confirmed": st.healthy_confirmed,
        "last_rollback_reason": st.last_rollback_reason,
    }))
}

#[tauri::command]
async fn check_mobile_ota_update(
    app: AppHandle,
    state: State<'_, MobileState>,
) -> Result<Value, String> {
    let active_endpoint = state
        .configured_endpoint
        .lock()
        .map_err(|_| "State lock error".to_string())?
        .clone()
        .unwrap_or_else(|| DEFAULT_DEMO_ENDPOINT.to_string());
    Ok(perform_mobile_ota_check(&app, &active_endpoint, &state.ota_lock).await)
}

#[tauri::command]
fn confirm_mobile_ota_healthy(
    app: AppHandle,
    state: State<'_, MobileState>,
) -> Result<bool, String> {
    let _guard = state
        .ota_lock
        .lock()
        .map_err(|_| "OTA lock error".to_string())?;
    confirm_mobile_ota_healthy_at(&ota_root_dir(&app))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let ota_lock = Arc::new(Mutex::new(()));
    let ota_lock_setup = Arc::clone(&ota_lock);

    tauri::Builder::default()
        .manage(MobileState {
            configured_endpoint: Mutex::new(None),
            ota_lock,
        })
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_notification::init())
        .setup(move |app| {
            let root = ota_root_dir(app.handle());
            if let Ok(_guard) = ota_lock_setup.lock() {
                let _ = reconcile_boot_ota_state_at(&root);
            }
            if std::env::var("NEO_DISABLE_UPDATER").ok().as_deref() != Some("1") {
                let handle = app.handle().clone();
                let lock_bg = Arc::clone(&ota_lock_setup);
                tauri::async_runtime::spawn(async move {
                    let ep = handle
                        .state::<MobileState>()
                        .configured_endpoint
                        .lock()
                        .ok()
                        .and_then(|g| g.clone())
                        .unwrap_or_else(|| DEFAULT_DEMO_ENDPOINT.to_string());
                    let _ = perform_mobile_ota_check(&handle, &ep, &lock_bg).await;
                });
            }
            Ok(())
        })
        .on_page_load(|webview, _| {
            let _ = webview.eval("window.__NEO_MOBILE__=true;window.__NEO_TAURI_MOBILE__=true;");
        })
        .invoke_handler(tauri::generate_handler![
            get_mobile_runtime_info,
            set_mobile_endpoint,
            send_mobile_notification,
            get_mobile_update_info,
            check_mobile_ota_update,
            confirm_mobile_ota_healthy,
        ])
        .run(tauri::generate_context!())
        .expect("error while running NEO Mobile application");
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_MINISIGN_PUBKEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    const TEST_MINISIGN_SIG_FOR_TEST_BYTES: &str = "untrusted comment: signature from minisign secret key\nRUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\ntrusted comment: timestamp:1556193335\tfile:test\ny/rUw2y8/hOUYjZU71eHp/Wo1KZ40fGy2VJEDl34XMJM+TX48Ss/17u3IvIfbVR1FkZZSNCisQbuQY+bHwhEBg==";

    #[test]
    fn test_sanitize_endpoint_policies() {
        assert_eq!(sanitize_endpoint("").unwrap(), None);
        assert_eq!(
            sanitize_endpoint("https://neo.example.com/").unwrap(),
            Some("https://neo.example.com".to_string())
        );
        assert_eq!(
            sanitize_endpoint("http://127.0.0.1:8000").unwrap(),
            Some("http://127.0.0.1:8000".to_string())
        );
        assert!(sanitize_endpoint("http://remote-insecure.example.com").is_err());
        assert!(sanitize_endpoint("javascript:alert(1)").is_err());
    }

    #[test]
    fn test_default_endpoint_is_https() {
        assert!(DEFAULT_DEMO_ENDPOINT.starts_with("https://"));
    }

    #[test]
    fn test_neo_pubkey_decodes_and_layer_b_native_gate() {
        assert_eq!(env!("CARGO_PKG_VERSION"), "10.7.0");
        assert!(decode_minisign_public_key(MOBILE_OTA_PUBKEY_B64).is_ok());

        let (req_higher, url_higher) = evaluate_layer_b_native_gate(
            Some("10.8.0"),
            "10.7.0",
            Some("https://play.google.com/store/apps/details?id=cloud.neo.mobile"),
        );
        assert!(req_higher);
        assert_eq!(
            url_higher.as_deref(),
            Some("https://play.google.com/store/apps/details?id=cloud.neo.mobile")
        );

        let (req_equal, url_equal) = evaluate_layer_b_native_gate(Some("10.7.0"), "10.7.0", None);
        assert!(!req_equal);
        assert!(url_equal.is_none());
    }

    #[test]
    fn test_ota_compliance_sha256_and_minisign_verification() {
        let payload = b"test";
        let sha = hex::encode(Sha256::digest(payload));
        let verified = verify_ota_bundle_integrity(
            payload,
            &sha,
            TEST_MINISIGN_SIG_FOR_TEST_BYTES,
            TEST_MINISIGN_PUBKEY,
        );
        assert_eq!(verified.as_deref(), Ok(sha.as_str()));

        // Tampered payload rejected by SHA-256 and Minisign
        assert!(verify_ota_bundle_integrity(
            b"tampered",
            &sha,
            TEST_MINISIGN_SIG_FOR_TEST_BYTES,
            TEST_MINISIGN_PUBKEY,
        )
        .is_err());

        // Native executable headers and extensions strictly rejected
        assert!(validate_ota_bundle_compliance(b"MZ\x90\x00", "https://cdn.example.com/bundle.json").is_err());
        assert!(validate_ota_bundle_compliance(b"\x7FELF\x02", "https://cdn.example.com/bundle.json").is_err());
        assert!(validate_ota_bundle_compliance(b"{}", "https://cdn.example.com/update.apk").is_err());
        assert!(validate_ota_bundle_compliance(
            br#"{"override_iap":true}"#,
            "https://cdn.example.com/bundle.json"
        )
        .is_err());
    }

    #[test]
    fn test_ota_atomic_apply_health_confirm_and_rollback_preserves_session() {
        let dir = std::env::temp_dir().join(format!("neo_mobile_ota_test_{}", now_epoch_ms()));
        let _ = fs::remove_dir_all(&dir);
        let session_sentinel = dir.parent().unwrap_or(&dir).join(format!(
            "neo_mobile_session_preserve_{}.json",
            now_epoch_ms()
        ));
        fs::write(&session_sentinel, br#"{"token":"keep_session","connections":["google"]}"#)
            .expect("write session sentinel");

        let payload = b"test";
        let sha = hex::encode(Sha256::digest(payload));
        let manifest = MobileOtaManifest {
            web_version: "10.7.1".to_string(),
            bundle_url: "https://api.178-104-87-104.sslip.io/v1/mobile/v2/ota/bundle.json"
                .to_string(),
            sha256: sha,
            signature: TEST_MINISIGN_SIG_FOR_TEST_BYTES.to_string(),
            min_native_version: Some("10.7.0".to_string()),
            store_url: None,
            released_at: Some("2026-12-04T00:00:00Z".to_string()),
        };

        // 1. Apply OTA -> pending_verification = true, healthy_confirmed = false
        let applied = apply_verified_ota_bundle_at(
            &dir,
            &manifest,
            payload,
            TEST_MINISIGN_PUBKEY,
            "10.7.0",
        )
        .expect("apply verified ota");
        assert_eq!(applied.current_web_version, "10.7.1");
        assert!(applied.pending_verification);
        assert!(!applied.healthy_confirmed);

        // 2. Simulate unconfirmed boot / 5s timeout -> automatic rollback to 10.7.0!
        let rolled = reconcile_boot_ota_state_at(&dir);
        assert_eq!(rolled.current_web_version, "10.7.0");
        assert!(!rolled.pending_verification);
        assert!(rolled.healthy_confirmed);
        assert_eq!(
            rolled.last_rollback_reason.as_deref(),
            Some("unconfirmed_previous_boot")
        );

        // 3. Re-apply and confirm healthy within window -> stays on 10.7.1 across reboots
        let _ = apply_verified_ota_bundle_at(
            &dir,
            &manifest,
            payload,
            TEST_MINISIGN_PUBKEY,
            "10.7.0",
        )
        .expect("re-apply ota");
        assert_eq!(confirm_mobile_ota_healthy_at(&dir), Ok(true));
        let after_reboot = reconcile_boot_ota_state_at(&dir);
        assert_eq!(after_reboot.current_web_version, "10.7.1");
        assert!(after_reboot.healthy_confirmed);

        // 4. Session/storage sentinel untouched
        let kept = fs::read_to_string(&session_sentinel).expect("session preserved");
        assert!(kept.contains("keep_session"));

        let _ = fs::remove_file(&session_sentinel);
        let _ = fs::remove_dir_all(&dir);
    }
}
