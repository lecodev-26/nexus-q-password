//! Bounded, atomic persistence for encrypted NQPW vault envelopes.
//!
//! This layer never serializes or writes plaintext. Callers must pass the complete
//! ciphertext envelope returned by `seal_payload`.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

#[cfg(not(windows))]
use atomic_write_file::AtomicWriteFile;

use crate::{HEADER_LEN, MAX_VAULT_BYTES, TAG_LEN};

/// Errors produced while reading or writing an encrypted vault file.
#[derive(Debug)]
pub enum VaultStorageError {
    Io(io::Error),
    TooLarge,
    InvalidFileType,
    InvalidEnvelope,
    PublishedButNotDurable(io::Error),
    CommitOutcomeUncertain(io::Error),
}

impl std::fmt::Display for VaultStorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(_) => f.write_str("Vault file could not be accessed."),
            Self::TooLarge => f.write_str("Vault file exceeds the supported size limit."),
            Self::InvalidFileType => f.write_str("Vault path must refer to a regular file."),
            Self::InvalidEnvelope => f.write_str("Vault envelope is malformed."),
            Self::PublishedButNotDurable(_) => {
                f.write_str("Vault was published, but directory durability could not be confirmed.")
            }
            Self::CommitOutcomeUncertain(_) => {
                f.write_str("Vault save failed; inspect the destination before retrying because publication may have completed.")
            }
        }
    }
}

impl std::error::Error for VaultStorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error)
            | Self::PublishedButNotDurable(error)
            | Self::CommitOutcomeUncertain(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for VaultStorageError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Atomically replace `path` with a complete encrypted NQPW envelope.
///
/// The temporary file is created in the destination directory and synced before
/// replacement. Unix uses `atomic-write-file` and syncs the parent directory; Windows
/// uses `MoveFileExW` with `MOVEFILE_WRITE_THROUGH`. Unix temporary files are mode `0600`.
pub fn save_envelope(path: impl AsRef<Path>, envelope: &[u8]) -> Result<(), VaultStorageError> {
    validate_envelope_shape(envelope)?;
    let path = path.as_ref();

    if let Ok(metadata) = fs::symlink_metadata(path)
        && (metadata.file_type().is_symlink() || !metadata.is_file())
    {
        return Err(VaultStorageError::InvalidFileType);
    }

    #[cfg(not(windows))]
    {
        let mut atomic = AtomicWriteFile::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            atomic.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        atomic.write_all(envelope)?;
        // On Unix, the atomic writer renames the staged file and then syncs the parent
        // directory. If that final sync fails, commit returns an error after publication.
        // The crate does not expose which stage failed, so callers must treat the outcome
        // as uncertain and inspect the destination before retrying.
        atomic
            .commit()
            .map_err(VaultStorageError::CommitOutcomeUncertain)?;
    }
    #[cfg(windows)]
    save_envelope_windows(path, envelope).map_err(VaultStorageError::CommitOutcomeUncertain)?;
    Ok(())
}

#[cfg(windows)]
fn save_envelope_windows(path: &Path, envelope: &[u8]) -> io::Result<()> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;

    for _ in 0..16 {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random)
            .map_err(|_| io::Error::other("secure temporary-name generation failed"))?;
        let mut suffix = String::with_capacity(random.len() * 2);
        for byte in random {
            use std::fmt::Write as _;
            write!(&mut suffix, "{byte:02x}").expect("writing to String cannot fail");
        }
        let mut temporary_name = OsString::from(".");
        temporary_name.push(name);
        temporary_name.push(".");
        temporary_name.push(suffix);
        temporary_name.push(".tmp");
        let temporary_path = parent.join(temporary_name);

        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary_path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };

        let write_result = file.write_all(envelope).and_then(|()| file.sync_all());
        drop(file);
        if let Err(error) = write_result {
            let _ = fs::remove_file(&temporary_path);
            return Err(error);
        }

        let source: Vec<u16> = temporary_path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let destination: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: both paths are NUL-terminated UTF-16 buffers that remain alive for the call.
        // The staged file is in the destination directory, so replacement stays on-volume.
        let published = unsafe {
            MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if published != 0 {
            return Ok(());
        }

        let error = io::Error::last_os_error();
        let _ = fs::remove_file(&temporary_path);
        return Err(error);
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique vault staging file",
    ))
}

/// Create a new encrypted vault atomically without replacing an existing path.
///
/// The complete envelope is written and synced to an exclusive temporary file in the
/// destination directory. A platform no-replace rename publishes that complete file
/// atomically. Platforms without a supported no-replace primitive fail closed.
pub fn create_envelope(path: impl AsRef<Path>, envelope: &[u8]) -> Result<(), VaultStorageError> {
    validate_envelope_shape(envelope)?;
    let path = path.as_ref();
    let (temporary_path, mut file) = create_staging_file(path)?;

    let write_result = file.write_all(envelope).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temporary_path);
        return Err(VaultStorageError::Io(error));
    }

    if let Err(error) = rename_noreplace(&temporary_path, path) {
        let _ = fs::remove_file(&temporary_path);
        if error.kind() == io::ErrorKind::AlreadyExists
            && let Ok(metadata) = fs::symlink_metadata(path)
            && (metadata.file_type().is_symlink() || !metadata.is_file())
        {
            return Err(VaultStorageError::InvalidFileType);
        }
        return Err(VaultStorageError::Io(error));
    }

    #[cfg(unix)]
    sync_parent_directory(path).map_err(VaultStorageError::PublishedButNotDurable)?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn rename_noreplace(source: &Path, destination: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let source = std::ffi::CString::new(source.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let destination = std::ffi::CString::new(destination.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: both paths are valid NUL-terminated C strings for the duration of the call.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE as _,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn rename_noreplace(source: &Path, destination: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let source = std::ffi::CString::new(source.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let destination = std::ffi::CString::new(destination.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: both paths are valid NUL-terminated C strings for the duration of the call.
    let result =
        unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_EXCL) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(windows)]
fn rename_noreplace(source: &Path, destination: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};

    let source: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let destination: Vec<u16> = destination
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    // SAFETY: both buffers are NUL-terminated and remain alive for the duration of the call.
    let result = unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    };
    if result != 0 {
        Ok(())
    } else {
        let error = io::Error::last_os_error();
        if matches!(error.raw_os_error(), Some(80 | 183)) {
            Err(io::Error::new(io::ErrorKind::AlreadyExists, error))
        } else {
            Err(error)
        }
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
)))]
fn rename_noreplace(_source: &Path, _destination: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "atomic no-replace publication is not supported on this platform",
    ))
}

fn create_staging_file(path: &Path) -> Result<(PathBuf, fs::File), VaultStorageError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| VaultStorageError::Io(io::Error::from(io::ErrorKind::InvalidInput)))?;

    for _ in 0..16 {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| {
            VaultStorageError::Io(io::Error::other("secure temporary-name generation failed"))
        })?;
        let mut suffix = String::with_capacity(random.len() * 2);
        for byte in random {
            use std::fmt::Write as _;
            write!(&mut suffix, "{byte:02x}").expect("writing to String cannot fail");
        }
        let mut temporary_name = OsString::from(".");
        temporary_name.push(name);
        temporary_name.push(".");
        temporary_name.push(suffix);
        temporary_name.push(".tmp");
        let temporary_path = parent.join(temporary_name);

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_CLOEXEC);
        }
        match options.open(&temporary_path) {
            Ok(file) => return Ok((temporary_path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(VaultStorageError::Io(error)),
        }
    }

    Err(VaultStorageError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique vault staging file",
    )))
}

#[cfg(unix)]
fn sync_parent_directory(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::File::open(parent)?.sync_all()
}

/// Atomically publish an encrypted NQBK backup to a user-selected destination.
pub fn save_backup_file(path: impl AsRef<Path>, envelope: &[u8]) -> Result<(), VaultStorageError> {
    validate_backup_shape(envelope)?;
    let path = path.as_ref();
    if let Ok(metadata) = fs::symlink_metadata(path)
        && (metadata.file_type().is_symlink() || !metadata.is_file())
    {
        return Err(VaultStorageError::InvalidFileType);
    }
    #[cfg(not(windows))]
    {
        let mut atomic = AtomicWriteFile::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            atomic.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        atomic.write_all(envelope)?;
        atomic
            .commit()
            .map_err(VaultStorageError::CommitOutcomeUncertain)?;
    }
    #[cfg(windows)]
    save_envelope_windows(path, envelope).map_err(VaultStorageError::CommitOutcomeUncertain)?;
    Ok(())
}

/// Read a bounded NQBK backup without following symbolic links or reparse points.
pub fn load_backup_file(path: impl AsRef<Path>) -> Result<Vec<u8>, VaultStorageError> {
    let path = path.as_ref();
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(VaultStorageError::InvalidFileType);
    }
    if metadata.len() > MAX_VAULT_BYTES as u64 {
        return Err(VaultStorageError::TooLarge);
    }
    let mut envelope = Vec::with_capacity(metadata.len() as usize);
    file.take((MAX_VAULT_BYTES + 1) as u64)
        .read_to_end(&mut envelope)?;
    if envelope.len() > MAX_VAULT_BYTES {
        return Err(VaultStorageError::TooLarge);
    }
    validate_backup_shape(&envelope)?;
    Ok(envelope)
}

fn validate_backup_shape(envelope: &[u8]) -> Result<(), VaultStorageError> {
    if envelope.len() > MAX_VAULT_BYTES {
        return Err(VaultStorageError::TooLarge);
    }
    if envelope.len() < HEADER_LEN + TAG_LEN || &envelope[..4] != b"NQBK" {
        return Err(VaultStorageError::InvalidEnvelope);
    }
    let declared = u64::from_be_bytes(
        envelope[58..66]
            .try_into()
            .map_err(|_| VaultStorageError::InvalidEnvelope)?,
    );
    let declared = usize::try_from(declared).map_err(|_| VaultStorageError::InvalidEnvelope)?;
    if declared < TAG_LEN || declared != envelope.len() - HEADER_LEN {
        return Err(VaultStorageError::InvalidEnvelope);
    }
    Ok(())
}

/// Read an encrypted envelope without following a symbolic link and with a hard size bound.
pub fn load_envelope(path: impl AsRef<Path>) -> Result<Vec<u8>, VaultStorageError> {
    let path = path.as_ref();
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: inspect the reparse point itself, not its target.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(VaultStorageError::InvalidFileType);
    }
    if metadata.len() > MAX_VAULT_BYTES as u64 {
        return Err(VaultStorageError::TooLarge);
    }

    let mut envelope = Vec::with_capacity(metadata.len() as usize);
    file.take((MAX_VAULT_BYTES + 1) as u64)
        .read_to_end(&mut envelope)?;
    if envelope.len() > MAX_VAULT_BYTES {
        return Err(VaultStorageError::TooLarge);
    }
    validate_envelope_shape(&envelope)?;
    Ok(envelope)
}

fn validate_envelope_shape(envelope: &[u8]) -> Result<(), VaultStorageError> {
    if envelope.len() > MAX_VAULT_BYTES {
        return Err(VaultStorageError::TooLarge);
    }
    if envelope.len() < HEADER_LEN + TAG_LEN || &envelope[..4] != b"NQPW" {
        return Err(VaultStorageError::InvalidEnvelope);
    }
    let declared = u64::from_be_bytes(
        envelope[58..66]
            .try_into()
            .map_err(|_| VaultStorageError::InvalidEnvelope)?,
    );
    let declared = usize::try_from(declared).map_err(|_| VaultStorageError::InvalidEnvelope)?;
    if declared < TAG_LEN || declared != envelope.len() - HEADER_LEN {
        return Err(VaultStorageError::InvalidEnvelope);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seal_payload;
    use std::fs::File;
    use std::sync::{Arc, Barrier};

    fn encrypted_fixture() -> Vec<u8> {
        seal_payload(b"test master password", b"encrypted vault fixture").expect("seal fixture")
    }

    #[test]
    fn backup_storage_round_trips_only_nqbk_containers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("recovery.nqbk");
        let backup =
            crate::seal_backup(b"independent backup passphrase", b"snapshot").expect("seal backup");
        save_backup_file(&path, &backup).expect("save backup");
        assert_eq!(load_backup_file(&path).expect("load backup"), backup);
        assert!(load_envelope(&path).is_err());
    }

    #[test]
    fn backup_storage_rejects_vault_envelopes_and_symlinks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target.nqbk");
        let vault = crate::seal_payload(b"vault master password", b"snapshot").expect("vault");
        assert!(save_backup_file(&target, &vault).is_err());
        let backup =
            crate::seal_backup(b"independent backup passphrase", b"snapshot").expect("backup");
        save_backup_file(&target, &backup).expect("save");
        #[cfg(unix)]
        {
            let link = dir.path().join("link.nqbk");
            std::os::unix::fs::symlink(&target, &link).expect("symlink");
            assert!(load_backup_file(&link).is_err());
        }
    }

    #[test]
    fn create_never_overwrites_an_existing_vault() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.nqpw");
        let original = encrypted_fixture();
        let replacement = encrypted_fixture();
        create_envelope(&path, &original).expect("create");
        assert!(create_envelope(&path, &replacement).is_err());
        assert_eq!(load_envelope(&path).expect("original remains"), original);
        assert_eq!(fs::read_dir(dir.path()).expect("list dir").count(), 1);
    }

    #[test]
    fn concurrent_creates_publish_exactly_one_complete_envelope() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.nqpw");
        let first = encrypted_fixture();
        let second = encrypted_fixture();
        let barrier = Arc::new(Barrier::new(3));

        let handles = [first.clone(), second.clone()].map(|envelope| {
            let path = path.clone();
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                create_envelope(path, &envelope)
            })
        });
        barrier.wait();
        let results = handles.map(|handle| handle.join().expect("create thread"));

        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        let stored = load_envelope(&path).expect("complete published envelope");
        assert!(stored == first || stored == second);
        assert_eq!(fs::read_dir(dir.path()).expect("list dir").count(), 1);
    }

    #[test]
    fn invalid_create_does_not_publish_a_destination() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.nqpw");
        assert!(matches!(
            create_envelope(&path, b"not an envelope"),
            Err(VaultStorageError::InvalidEnvelope)
        ));
        assert!(!path.exists());
        assert_eq!(fs::read_dir(dir.path()).expect("list dir").count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn newly_created_vault_has_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.nqpw");
        create_envelope(&path, &encrypted_fixture()).expect("create");
        assert_eq!(
            fs::metadata(path).expect("metadata").permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn saves_and_reopens_complete_envelope() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.nqpw");
        let envelope = encrypted_fixture();
        save_envelope(&path, &envelope).expect("save");
        assert_eq!(load_envelope(&path).expect("load"), envelope);
        assert_eq!(fs::read_dir(dir.path()).expect("list dir").count(), 1);
    }

    #[test]
    fn save_replaces_existing_vault_with_a_complete_envelope() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.nqpw");
        let original = encrypted_fixture();
        let replacement = encrypted_fixture();
        save_envelope(&path, &original).expect("initial save");
        save_envelope(&path, &replacement).expect("atomic replacement");
        assert_eq!(
            load_envelope(&path).expect("replacement is complete"),
            replacement
        );
        assert_eq!(fs::read_dir(dir.path()).expect("list dir").count(), 1);
    }

    #[test]
    fn failed_validation_preserves_existing_vault() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.nqpw");
        let original = encrypted_fixture();
        save_envelope(&path, &original).expect("initial save");
        assert!(matches!(
            save_envelope(&path, b"not an envelope"),
            Err(VaultStorageError::InvalidEnvelope)
        ));
        assert_eq!(load_envelope(&path).expect("old vault remains"), original);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_destinations_and_sources() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target.nqpw");
        let link = dir.path().join("link.nqpw");
        fs::write(&target, b"do not touch").expect("target");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(matches!(
            save_envelope(&link, &encrypted_fixture()),
            Err(VaultStorageError::InvalidFileType)
        ));
        assert!(matches!(
            create_envelope(&link, &encrypted_fixture()),
            Err(VaultStorageError::InvalidFileType)
        ));
        assert!(load_envelope(&link).is_err());
        assert_eq!(
            fs::read(&target).expect("target unchanged"),
            b"do not touch"
        );
    }

    #[cfg(unix)]
    #[test]
    fn saved_vault_permissions_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.nqpw");
        save_envelope(&path, &encrypted_fixture()).expect("save");
        assert_eq!(
            fs::metadata(path).expect("metadata").permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn filesystem_failure_keeps_previous_vault_and_cleans_temp_file() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.nqpw");
        let original = encrypted_fixture();
        save_envelope(&path, &original).expect("initial save");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).expect("lock dir");
        let result = save_envelope(&path, &encrypted_fixture());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("unlock dir");
        assert!(result.is_err());
        assert_eq!(load_envelope(&path).expect("old vault remains"), original);
        assert_eq!(fs::read_dir(dir.path()).expect("list dir").count(), 1);
    }

    #[test]
    fn rejects_truncated_and_oversized_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.nqpw");
        fs::write(&path, b"NQPW").expect("write truncated");
        assert!(matches!(
            load_envelope(&path),
            Err(VaultStorageError::InvalidEnvelope)
        ));
        let file = File::create(&path).expect("create");
        file.set_len((MAX_VAULT_BYTES + 1) as u64).expect("extend");
        assert!(matches!(
            load_envelope(&path),
            Err(VaultStorageError::TooLarge)
        ));
    }
}
