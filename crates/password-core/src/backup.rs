//! Independent password-protected backup container (NQBK v1).
//!
//! Backups use their own random salt and nonce and a user-supplied password that
//! is independent from the vault master password. The complete header is AEAD AAD.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"NQBK";
const VERSION: u8 = 1;
const KDF_ARGON2ID: u8 = 1;
const CIPHER_XCHACHA20_POLY1305: u8 = 1;
const HEADER_LEN: usize = 66;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const MEMORY_KIB: u32 = 64 * 1024;
const ITERATIONS: u32 = 3;
const PARALLELISM: u8 = 1;
const MAX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum BackupError {
    InvalidPassword,
    InvalidFormat,
    UnsupportedVersion,
    UnsupportedAlgorithm,
    UnsafeParameters,
    TooLarge,
    RandomnessUnavailable,
    EncryptionFailed,
    AuthenticationFailed,
}

impl std::fmt::Display for BackupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidPassword => "Backup password must contain between 12 and 1024 bytes.",
            Self::InvalidFormat => "Backup file is malformed.",
            Self::UnsupportedVersion => "Backup format version is not supported.",
            Self::UnsupportedAlgorithm => "Backup cryptographic algorithm is not supported.",
            Self::UnsafeParameters => "Backup key-derivation parameters are outside safe limits.",
            Self::TooLarge => "Backup file exceeds the supported size limit.",
            Self::RandomnessUnavailable => "Secure random number generation is unavailable.",
            Self::EncryptionFailed => "Backup encryption failed.",
            Self::AuthenticationFailed => {
                "Backup could not be authenticated. Check the backup password or file integrity."
            }
        })
    }
}

impl std::error::Error for BackupError {}

/// Encrypt a validated vault-document snapshot using an independent backup password.
pub fn seal_backup(password: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, BackupError> {
    if !(12..=1024).contains(&password.len()) {
        return Err(BackupError::InvalidPassword);
    }
    if plaintext.len() > MAX_BYTES - HEADER_LEN - TAG_LEN {
        return Err(BackupError::TooLarge);
    }

    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|_| BackupError::RandomnessUnavailable)?;
    getrandom::fill(&mut nonce).map_err(|_| BackupError::RandomnessUnavailable)?;

    let params = Params::new(
        MEMORY_KIB,
        ITERATIONS,
        u32::from(PARALLELISM),
        Some(KEY_LEN),
    )
    .map_err(|_| BackupError::UnsafeParameters)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, &salt, key.as_mut())
        .map_err(|_| BackupError::EncryptionFailed)?;

    let ciphertext_len = plaintext.len() + TAG_LEN;
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.push(KDF_ARGON2ID);
    header.push(CIPHER_XCHACHA20_POLY1305);
    header.push(0);
    header.extend_from_slice(&MEMORY_KIB.to_be_bytes());
    header.extend_from_slice(&ITERATIONS.to_be_bytes());
    header.push(PARALLELISM);
    header.push(KEY_LEN as u8);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&(ciphertext_len as u64).to_be_bytes());

    let cipher =
        XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| BackupError::EncryptionFailed)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| BackupError::EncryptionFailed)?;
    header.extend_from_slice(&ciphertext);
    Ok(header)
}

/// Authenticate and decrypt an NQBK v1 backup into zeroizing memory.
pub fn open_backup(password: &[u8], envelope: &[u8]) -> Result<Zeroizing<Vec<u8>>, BackupError> {
    if !(12..=1024).contains(&password.len()) {
        return Err(BackupError::InvalidPassword);
    }
    if envelope.len() > MAX_BYTES {
        return Err(BackupError::TooLarge);
    }
    if envelope.len() < HEADER_LEN + TAG_LEN {
        return Err(BackupError::InvalidFormat);
    }
    let header = &envelope[..HEADER_LEN];
    if &header[..4] != MAGIC || header[7] != 0 || header[17] != KEY_LEN as u8 {
        return Err(BackupError::InvalidFormat);
    }
    if header[4] != VERSION {
        return Err(BackupError::UnsupportedVersion);
    }
    if header[5] != KDF_ARGON2ID || header[6] != CIPHER_XCHACHA20_POLY1305 {
        return Err(BackupError::UnsupportedAlgorithm);
    }
    let memory_kib = u32::from_be_bytes(
        header[8..12]
            .try_into()
            .map_err(|_| BackupError::InvalidFormat)?,
    );
    let iterations = u32::from_be_bytes(
        header[12..16]
            .try_into()
            .map_err(|_| BackupError::InvalidFormat)?,
    );
    let parallelism = header[16];
    // NQBK v1 has one fixed KDF profile. Do not let untrusted backup headers
    // increase memory or CPU work beyond the profile this implementation emits.
    if memory_kib != MEMORY_KIB || iterations != ITERATIONS || parallelism != PARALLELISM {
        return Err(BackupError::UnsafeParameters);
    }
    let declared = u64::from_be_bytes(
        header[58..66]
            .try_into()
            .map_err(|_| BackupError::InvalidFormat)?,
    );
    let declared = usize::try_from(declared).map_err(|_| BackupError::TooLarge)?;
    if !(TAG_LEN..=MAX_BYTES - HEADER_LEN).contains(&declared)
        || envelope.len() != HEADER_LEN + declared
    {
        return Err(BackupError::InvalidFormat);
    }
    let salt: [u8; SALT_LEN] = header[18..34]
        .try_into()
        .map_err(|_| BackupError::InvalidFormat)?;
    let nonce: [u8; NONCE_LEN] = header[34..58]
        .try_into()
        .map_err(|_| BackupError::InvalidFormat)?;
    let params = Params::new(
        memory_kib,
        iterations,
        u32::from(parallelism),
        Some(KEY_LEN),
    )
    .map_err(|_| BackupError::UnsafeParameters)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, &salt, key.as_mut())
        .map_err(|_| BackupError::EncryptionFailed)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|_| BackupError::AuthenticationFailed)?;
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &envelope[HEADER_LEN..],
                aad: header,
            },
        )
        .map_err(|_| BackupError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &[u8] = b"independent backup passphrase";

    #[test]
    fn backup_round_trip_uses_a_distinct_format_and_random_salt_and_nonce() {
        let first = seal_backup(PASSWORD, b"complete vault snapshot").expect("seal");
        let second = seal_backup(PASSWORD, b"complete vault snapshot").expect("seal again");
        assert_eq!(&first[..4], b"NQBK");
        assert_eq!(
            open_backup(PASSWORD, &first).expect("open").as_slice(),
            b"complete vault snapshot"
        );
        assert_ne!(&first[18..34], &second[18..34]);
        assert_ne!(&first[34..58], &second[34..58]);
    }

    #[test]
    fn wrong_backup_password_fails_authentication() {
        let backup = seal_backup(PASSWORD, b"snapshot").expect("seal");
        assert_eq!(
            open_backup(b"a different backup passphrase", &backup).unwrap_err(),
            BackupError::AuthenticationFailed
        );
    }

    #[test]
    fn tampered_header_and_ciphertext_fail_authentication() {
        let backup = seal_backup(PASSWORD, b"snapshot").expect("seal");
        let mut header = backup.clone();
        header[18] ^= 1;
        assert_eq!(
            open_backup(PASSWORD, &header).unwrap_err(),
            BackupError::AuthenticationFailed
        );
        let mut ciphertext = backup;
        *ciphertext.last_mut().expect("tag") ^= 1;
        assert_eq!(
            open_backup(PASSWORD, &ciphertext).unwrap_err(),
            BackupError::AuthenticationFailed
        );
    }

    #[test]
    fn unsupported_backup_kdf_cost_is_rejected_before_derivation() {
        let mut backup = seal_backup(PASSWORD, b"snapshot").expect("seal");
        backup[8..12].copy_from_slice(&(256 * 1024u32).to_be_bytes());
        assert_eq!(
            open_backup(PASSWORD, &backup).unwrap_err(),
            BackupError::UnsafeParameters
        );
    }

    #[test]
    fn truncated_and_trailing_backup_data_are_rejected_before_decryption() {
        let backup = seal_backup(PASSWORD, b"snapshot").expect("seal");
        let mut truncated = backup.clone();
        truncated.pop();
        assert_eq!(
            open_backup(PASSWORD, &truncated).unwrap_err(),
            BackupError::InvalidFormat
        );
        let mut trailing = backup;
        trailing.push(0);
        assert_eq!(
            open_backup(PASSWORD, &trailing).unwrap_err(),
            BackupError::InvalidFormat
        );
    }

    #[test]
    fn full_vault_document_backup_restore_round_trip_keeps_vault_password_independent() {
        use crate::{CredentialRecord, VaultDocument, VaultSession};

        let mut document = VaultDocument::default();
        let credential_id = crate::generate_credential_id().expect("credential id");
        document
            .upsert(
                CredentialRecord {
                    id: credential_id,
                    title: "Example account".into(),
                    username: "user@example.test".into(),
                    password: "credential secret".into(),
                    url: "https://example.test".into(),
                    notes: "private note".into(),
                    category: "Personal".into(),
                    tags: vec!["backup".into()],
                    favorite: true,
                    created_at: 0,
                    updated_at: 0,
                },
                1,
            )
            .expect("add record");
        let source_plaintext = document.to_plaintext().expect("serialize document");
        let (session, _) = VaultSession::create(b"vault master password", &source_plaintext)
            .expect("create vault session");
        let backup = seal_backup(PASSWORD, &source_plaintext).expect("create independent backup");

        assert_eq!(
            open_backup(b"vault master password", &backup).unwrap_err(),
            BackupError::AuthenticationFailed
        );
        assert!(VaultSession::unlock(PASSWORD, &backup).is_err());

        let restored_plaintext = open_backup(PASSWORD, &backup).expect("authenticate backup");
        let restored_document =
            VaultDocument::from_plaintext(&restored_plaintext).expect("validate complete schema");
        assert_eq!(restored_document.records().len(), 1);
        assert_eq!(restored_document.records()[0].title, "Example account");
        assert_eq!(restored_document.records()[0].password, "credential secret");

        let restored_canonical = restored_document.to_plaintext().expect("canonicalize");
        let restored_vault_envelope = session
            .seal(&restored_canonical)
            .expect("re-encrypt with vault key");
        let reopened = session
            .open(&restored_vault_envelope)
            .expect("open restored vault envelope");
        let reopened_document =
            VaultDocument::from_plaintext(&reopened).expect("validate reopened document");
        assert_eq!(reopened_document.records()[0].password, "credential secret");
    }

    #[test]
    fn authenticated_backup_with_invalid_logical_schema_is_rejected_before_restore() {
        let invalid_document = br#"{"schema_version":999,"records":[]}"#;
        let backup = seal_backup(PASSWORD, invalid_document).expect("seal backup");
        let plaintext = open_backup(PASSWORD, &backup).expect("authenticate backup");
        assert!(crate::VaultDocument::from_plaintext(&plaintext).is_err());
    }

    #[test]
    fn vault_envelopes_cannot_be_opened_as_backups_and_backup_password_is_required() {
        let backup = seal_backup(PASSWORD, b"snapshot").expect("seal");
        assert_eq!(
            open_backup(b"short", &backup).unwrap_err(),
            BackupError::InvalidPassword
        );
        let vault = crate::seal_payload(b"vault master password", b"snapshot").expect("vault");
        assert_eq!(
            open_backup(PASSWORD, &vault).unwrap_err(),
            BackupError::InvalidFormat
        );
    }
}
