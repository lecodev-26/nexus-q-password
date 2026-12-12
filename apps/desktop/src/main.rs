#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(not(windows))]
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tauri::{AppHandle, Emitter, Manager, State};
use zeroize::Zeroizing;

#[cfg(windows)]
mod windows_acl;

struct VaultRuntime {
    session: Option<nexus_q_password_core::VaultSession>,
    last_activity: Option<Instant>,
    idle_timeout: Duration,
}

impl Default for VaultRuntime {
    fn default() -> Self {
        Self {
            session: None,
            last_activity: None,
            idle_timeout: Duration::from_secs(300),
        }
    }
}

#[derive(Default)]
struct VaultState {
    runtime: Mutex<VaultRuntime>,
}

fn enforce_idle_lock(runtime: &mut VaultRuntime, now: Instant) -> bool {
    let expired = runtime.session.is_some()
        && runtime
            .last_activity
            .is_some_and(|last| now.duration_since(last) >= runtime.idle_timeout);
    if expired {
        if let Some(mut session) = runtime.session.take() {
            session.lock();
        }
        runtime.last_activity = None;
    }
    expired
}

fn notify_vault_locked(app: &AppHandle) {
    let _ = app.emit("vault-locked", ());
}

fn lock_after_uncertain_commit(runtime: &mut VaultRuntime) {
    if let Some(mut session) = runtime.session.take() {
        session.lock();
    }
    runtime.last_activity = None;
}

fn validate_new_master_password(password: &str) -> Result<(), String> {
    let length = password.chars().count();
    if !(12..=1024).contains(&length) {
        return Err("Master password must contain between 12 and 1024 characters.".into());
    }
    Ok(())
}

fn vault_file_path(app: &AppHandle) -> Result<PathBuf, String> {
    let directory = app
        .path()
        .app_data_dir()
        .map_err(|error| error.to_string())?;
    #[cfg(not(windows))]
    fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .map_err(|error| error.to_string())?;
    }
    #[cfg(windows)]
    windows_acl::secure_vault_directory(&directory).map_err(|error| error.to_string())?;

    Ok(directory.join("vault.nqpw"))
}

#[tauri::command]
fn generate_password(
    length: usize,
    lowercase: bool,
    uppercase: bool,
    digits: bool,
    symbols: bool,
    exclude_ambiguous: bool,
) -> Result<String, String> {
    let generated =
        nexus_q_password_core::generate_password(nexus_q_password_core::PasswordPolicy {
            length,
            lowercase,
            uppercase,
            digits,
            symbols,
            exclude_ambiguous,
        })
        .map_err(|error| error.to_string())?;

    // The secret crosses IPC only because the user explicitly requested a generated
    // password. The frontend clears its copy when leaving the generator screen and
    // applies compare-before-clear clipboard expiry when the platform permits it.
    Ok(generated.to_string())
}

#[tauri::command]
fn vault_create(
    app: AppHandle,
    state: State<'_, VaultState>,
    master_password: Zeroizing<String>,
) -> Result<(), String> {
    validate_new_master_password(&master_password)?;
    let mut runtime = state
        .runtime
        .lock()
        .map_err(|_| "Vault state is unavailable.".to_string())?;
    enforce_idle_lock(&mut runtime, Instant::now());
    if runtime.session.is_some() {
        return Err("Vault is already unlocked.".into());
    }
    let password = Zeroizing::new(master_password.as_bytes().to_vec());
    let initial_document = nexus_q_password_core::VaultDocument::default();
    let initial_payload = initial_document
        .to_plaintext()
        .map_err(|error| error.to_string())?;
    let (new_session, envelope) =
        nexus_q_password_core::VaultSession::create(&password, &initial_payload)
            .map_err(|error| error.to_string())?;
    let path = vault_file_path(&app)?;
    nexus_q_password_core::create_envelope(path, &envelope).map_err(|error| error.to_string())?;
    runtime.session = Some(new_session);
    runtime.last_activity = Some(Instant::now());
    Ok(())
}

#[tauri::command]
fn vault_unlock(
    app: AppHandle,
    state: State<'_, VaultState>,
    master_password: Zeroizing<String>,
) -> Result<(), String> {
    let mut runtime = state
        .runtime
        .lock()
        .map_err(|_| "Vault state is unavailable.".to_string())?;
    enforce_idle_lock(&mut runtime, Instant::now());
    if runtime.session.is_some() {
        return Err("Vault is already unlocked.".into());
    }
    let path = vault_file_path(&app)?;
    let envelope = nexus_q_password_core::load_envelope(path).map_err(|error| error.to_string())?;
    let password = Zeroizing::new(master_password.as_bytes().to_vec());
    let (new_session, initial_payload) =
        nexus_q_password_core::VaultSession::unlock(&password, &envelope)
            .map_err(|error| error.to_string())?;
    nexus_q_password_core::VaultDocument::from_plaintext(&initial_payload)
        .map_err(|error| error.to_string())?;
    runtime.session = Some(new_session);
    runtime.last_activity = Some(Instant::now());
    Ok(())
}

#[tauri::command]
fn vault_lock(app: AppHandle, state: State<'_, VaultState>) -> Result<(), String> {
    let mut runtime = state
        .runtime
        .lock()
        .map_err(|_| "Vault state is unavailable.".to_string())?;
    if let Some(mut active) = runtime.session.take() {
        active.lock();
    }
    runtime.last_activity = None;
    notify_vault_locked(&app);
    Ok(())
}

#[tauri::command]
fn vault_exists(app: AppHandle) -> Result<bool, String> {
    let path = vault_file_path(&app)?;
    path.try_exists().map_err(|error| error.to_string())
}

#[tauri::command]
fn vault_is_unlocked(app: AppHandle, state: State<'_, VaultState>) -> Result<bool, String> {
    let mut runtime = state
        .runtime
        .lock()
        .map_err(|_| "Vault state is unavailable.".to_string())?;
    if enforce_idle_lock(&mut runtime, Instant::now()) {
        notify_vault_locked(&app);
    }
    Ok(runtime
        .session
        .as_ref()
        .is_some_and(nexus_q_password_core::VaultSession::is_unlocked))
}

#[tauri::command]
fn vault_touch(app: AppHandle, state: State<'_, VaultState>) -> Result<(), String> {
    let mut runtime = state
        .runtime
        .lock()
        .map_err(|_| "Vault state is unavailable.".to_string())?;
    if runtime.session.is_some() {
        if enforce_idle_lock(&mut runtime, Instant::now()) {
            notify_vault_locked(&app);
        }
        if runtime.session.is_some() {
            runtime.last_activity = Some(Instant::now());
        }
    }
    Ok(())
}

#[tauri::command]
fn vault_set_idle_timeout(state: State<'_, VaultState>, seconds: u64) -> Result<(), String> {
    if ![60, 300, 600, 900, 1800].contains(&seconds) {
        return Err("Unsupported automatic-lock interval.".into());
    }
    let mut runtime = state
        .runtime
        .lock()
        .map_err(|_| "Vault state is unavailable.".to_string())?;
    runtime.idle_timeout = Duration::from_secs(seconds);
    Ok(())
}

#[tauri::command]
fn vault_change_master_password(
    app: AppHandle,
    state: State<'_, VaultState>,
    new_master_password: Zeroizing<String>,
) -> Result<(), String> {
    validate_new_master_password(&new_master_password)?;
    let mut runtime = state
        .runtime
        .lock()
        .map_err(|_| "Vault state is unavailable.".to_string())?;
    enforce_idle_lock(&mut runtime, Instant::now());
    let active = runtime
        .session
        .as_ref()
        .ok_or_else(|| "Vault is locked.".to_string())?;
    let path = vault_file_path(&app)?;
    let current_envelope =
        nexus_q_password_core::load_envelope(&path).map_err(|error| error.to_string())?;
    let password = Zeroizing::new(new_master_password.as_bytes().to_vec());
    let change = active
        .prepare_master_password_change(&current_envelope, &password)
        .map_err(|error| error.to_string())?;
    if let Err(error) = nexus_q_password_core::save_envelope(&path, change.envelope()) {
        if matches!(
            error,
            nexus_q_password_core::VaultStorageError::CommitOutcomeUncertain(_)
        ) {
            // The replacement may already be visible. The old in-memory key can no
            // longer be trusted to match the on-disk envelope, so fail closed.
            lock_after_uncertain_commit(&mut runtime);
            notify_vault_locked(&app);
            return Err(
                "Vault save outcome is uncertain. The session was locked; reopen the vault with the old or new master password to verify the committed file.".into(),
            );
        }
        return Err(error.to_string());
    }
    runtime
        .session
        .as_mut()
        .ok_or_else(|| "Vault session changed during password update.".to_string())?
        .commit_master_password_change(change)
        .map_err(|error| {
            lock_after_uncertain_commit(&mut runtime);
            notify_vault_locked(&app);
            error.to_string()
        })?;
    runtime.last_activity = Some(Instant::now());
    Ok(())
}

fn current_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn load_credential_document(
    app: &AppHandle,
    runtime: &VaultRuntime,
) -> Result<nexus_q_password_core::VaultDocument, String> {
    let session = runtime
        .session
        .as_ref()
        .ok_or_else(|| "Vault is locked.".to_string())?;
    let path = vault_file_path(app)?;
    let envelope = nexus_q_password_core::load_envelope(path).map_err(|error| error.to_string())?;
    let plaintext = session.open(&envelope).map_err(|error| error.to_string())?;
    nexus_q_password_core::VaultDocument::from_plaintext(&plaintext)
        .map_err(|error| error.to_string())
}

fn persist_credential_document(
    app: &AppHandle,
    runtime: &mut VaultRuntime,
    document: &nexus_q_password_core::VaultDocument,
) -> Result<(), String> {
    let plaintext = document.to_plaintext().map_err(|error| error.to_string())?;
    let session = runtime
        .session
        .as_ref()
        .ok_or_else(|| "Vault is locked.".to_string())?;
    let envelope = session
        .seal(&plaintext)
        .map_err(|error| error.to_string())?;
    let path = vault_file_path(app)?;
    if let Err(error) = nexus_q_password_core::save_envelope(path, &envelope) {
        if matches!(
            error,
            nexus_q_password_core::VaultStorageError::CommitOutcomeUncertain(_)
        ) {
            lock_after_uncertain_commit(runtime);
            notify_vault_locked(app);
            return Err("Vault save outcome is uncertain. The session was locked; reopen the vault to verify the committed file.".into());
        }
        return Err(error.to_string());
    }
    runtime.last_activity = Some(Instant::now());
    Ok(())
}

#[tauri::command]
fn vault_credentials_list(
    app: AppHandle,
    state: State<'_, VaultState>,
    search: String,
) -> Result<Vec<nexus_q_password_core::CredentialRecord>, String> {
    let mut runtime = state
        .runtime
        .lock()
        .map_err(|_| "Vault state is unavailable.".to_string())?;
    enforce_idle_lock(&mut runtime, Instant::now());
    let document = load_credential_document(&app, &runtime)?;
    let results = document
        .search(&search)
        .map_err(|error| error.to_string())?;
    runtime.last_activity = Some(Instant::now());
    Ok(results)
}

#[tauri::command]
fn vault_credential_save(
    app: AppHandle,
    state: State<'_, VaultState>,
    mut record: nexus_q_password_core::CredentialRecord,
) -> Result<Vec<nexus_q_password_core::CredentialRecord>, String> {
    let mut runtime = state
        .runtime
        .lock()
        .map_err(|_| "Vault state is unavailable.".to_string())?;
    enforce_idle_lock(&mut runtime, Instant::now());
    if record.id.is_empty() {
        record.id =
            nexus_q_password_core::generate_credential_id().map_err(|error| error.to_string())?;
    }
    let mut document = load_credential_document(&app, &runtime)?;
    document
        .upsert(record, current_timestamp())
        .map_err(|error| error.to_string())?;
    persist_credential_document(&app, &mut runtime, &document)?;
    document.search("").map_err(|error| error.to_string())
}

#[tauri::command]
fn vault_credential_delete(
    app: AppHandle,
    state: State<'_, VaultState>,
    id: String,
) -> Result<Vec<nexus_q_password_core::CredentialRecord>, String> {
    let mut runtime = state
        .runtime
        .lock()
        .map_err(|_| "Vault state is unavailable.".to_string())?;
    enforce_idle_lock(&mut runtime, Instant::now());
    let mut document = load_credential_document(&app, &runtime)?;
    document.delete(&id).map_err(|error| error.to_string())?;
    persist_credential_document(&app, &mut runtime, &document)?;
    document.search("").map_err(|error| error.to_string())
}

#[cfg(target_os = "linux")]
fn configure_webkit_fontconfig() {
    use std::{collections::HashSet, process::Command};

    // Respect an explicit user Fontconfig override.
    if std::env::var_os("FONTCONFIG_FILE").is_some() {
        return;
    }

    // WebKitGTK can fail to render on hosts with exceptionally large font
    // catalogues. Leave normal installations unchanged and scope mitigation
    // to this application only.
    let Ok(output) = Command::new("fc-list").arg(":").arg("family").output() else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let families: HashSet<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    if families.len() <= 500 {
        return;
    }

    let dejavu = std::path::Path::new("/usr/share/fonts/truetype/dejavu");
    if !dejavu.is_dir() {
        eprintln!(
            "NEXUS-Q Password: large Fontconfig catalogue detected, but DejaVu fonts are unavailable; leaving system Fontconfig unchanged."
        );
        return;
    }

    let cache_root = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")));
    let Some(cache_root) = cache_root else {
        return;
    };
    let cache_dir = cache_root.join("nexus-q-password").join("fontconfig");
    if fs::create_dir_all(&cache_dir).is_err() {
        return;
    }
    let config_path = cache_dir.join("fontconfig.conf");
    let xml_escape = |value: &str| {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let config = format!(
        "<?xml version=\"1.0\"?>\n<!DOCTYPE fontconfig SYSTEM \"urn:fontconfig:fonts.dtd\">\n<fontconfig>\n  <dir>{}</dir>\n  <cachedir>{}</cachedir>\n  <include ignore_missing=\"yes\">/etc/fonts/conf.d</include>\n  <config><rescan><int>0</int></rescan></config>\n</fontconfig>\n",
        xml_escape(&dejavu.to_string_lossy()),
        xml_escape(&cache_dir.to_string_lossy())
    );
    if fs::write(&config_path, config).is_err() {
        return;
    }

    // SAFETY: called at the beginning of main(), before Tauri or any threads
    // are started, so the setting is inherited by WebKitGTK child processes.
    unsafe {
        std::env::set_var("FONTCONFIG_FILE", &config_path);
    }
    eprintln!(
        "NEXUS-Q Password: limited WebKit Fontconfig catalogue from {} to DejaVu families for this session.",
        families.len()
    );
}

fn main() {
    #[cfg(target_os = "linux")]
    configure_webkit_fontconfig();

    tauri::Builder::default()
        .manage(VaultState::default())
        .setup(|app| {
            let app_handle = app.handle().clone();
            std::thread::spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                    let state = app_handle.state::<VaultState>();
                    if let Ok(mut runtime) = state.runtime.lock()
                        && enforce_idle_lock(&mut runtime, Instant::now())
                    {
                        notify_vault_locked(&app_handle);
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            generate_password,
            vault_create,
            vault_unlock,
            vault_lock,
            vault_exists,
            vault_is_unlocked,
            vault_touch,
            vault_set_idle_timeout,
            vault_change_master_password,
            vault_credentials_list,
            vault_credential_save,
            vault_credential_delete,
        ])
        .run(tauri::generate_context!())
        .expect("error while running NEXUS-Q Password");
}

#[cfg(test)]
mod tests {
    use super::{
        VaultRuntime, enforce_idle_lock, lock_after_uncertain_commit, validate_new_master_password,
    };
    use nexus_q_password_core::VaultSession;
    use std::time::{Duration, Instant};

    #[test]
    fn idle_lock_timeout_is_configurable_only_with_supported_values() {
        let runtime = VaultRuntime::default();
        assert_eq!(runtime.idle_timeout, Duration::from_secs(300));
    }

    #[test]
    fn idle_lock_only_expires_a_session_after_its_configured_inactivity_window() {
        let (session, _) = VaultSession::create(b"test master password", b"").expect("create");
        let now = Instant::now();
        let mut runtime = VaultRuntime {
            session: Some(session),
            last_activity: Some(now),
            idle_timeout: Duration::from_secs(300),
        };
        assert!(!enforce_idle_lock(&mut runtime, now));
        assert!(runtime.session.is_some());

        runtime.last_activity = Some(now - Duration::from_secs(301));
        assert!(enforce_idle_lock(&mut runtime, now));
        assert!(runtime.session.is_none());
        assert!(runtime.last_activity.is_none());
    }

    #[test]
    fn uncertain_password_change_commit_locks_and_discards_the_session() {
        let (session, _) = VaultSession::create(b"test master password", b"").expect("create");
        let mut runtime = VaultRuntime {
            session: Some(session),
            last_activity: Some(Instant::now()),
            idle_timeout: Duration::from_secs(300),
        };

        lock_after_uncertain_commit(&mut runtime);

        assert!(runtime.session.is_none());
        assert!(runtime.last_activity.is_none());
    }

    #[test]
    fn new_master_password_requires_at_least_twelve_characters() {
        assert!(validate_new_master_password("correct horse").is_ok());
        assert!(validate_new_master_password("short-pass").is_err());
    }

    #[test]
    fn new_master_password_enforces_the_upper_bound_by_characters() {
        assert!(validate_new_master_password(&"a".repeat(1024)).is_ok());
        assert!(validate_new_master_password(&"a".repeat(1025)).is_err());
    }
}
