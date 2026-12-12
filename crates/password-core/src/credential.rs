//! Versioned logical vault document and encrypted credential record schema.
//!
//! This module only handles plaintext while the caller owns an authenticated
//! `VaultSession`; persistence must always use the session's encrypted envelope.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const DOCUMENT_VERSION: u32 = 1;
const MAX_RECORDS: usize = 10_000;
const MAX_TITLE: usize = 120;
const MAX_USERNAME: usize = 512;
const MAX_PASSWORD: usize = 4_096;
const MAX_URL: usize = 2_048;
const MAX_NOTES: usize = 8_192;
const MAX_CATEGORY: usize = 64;
const MAX_TAGS: usize = 20;
const MAX_TAG: usize = 32;
const MAX_SEARCH: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialError {
    InvalidDocument,
    UnsupportedDocumentVersion,
    TooManyRecords,
    InvalidId,
    InvalidTitle,
    InvalidUrl,
    FieldTooLong(&'static str),
    TooManyTags,
    InvalidTag,
    DuplicateId,
    NotFound,
    RandomnessUnavailable,
    InvalidSearch,
}

impl std::fmt::Display for CredentialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidDocument => f.write_str("Vault credential document is invalid."),
            Self::UnsupportedDocumentVersion => {
                f.write_str("Vault credential document version is not supported.")
            }
            Self::TooManyRecords => f.write_str("Vault contains too many credential records."),
            Self::InvalidId => f.write_str("Credential identifier is invalid."),
            Self::InvalidTitle => f.write_str("Credential title is required."),
            Self::InvalidUrl => f.write_str("Credential URL must use HTTP or HTTPS."),
            Self::FieldTooLong(field) => write!(f, "Credential {field} exceeds its size limit."),
            Self::TooManyTags => f.write_str("Credential contains too many tags."),
            Self::InvalidTag => f.write_str("Credential tag is invalid."),
            Self::DuplicateId => f.write_str("Credential identifier already exists."),
            Self::NotFound => f.write_str("Credential was not found."),
            Self::RandomnessUnavailable => {
                f.write_str("Secure random number generation is unavailable.")
            }
            Self::InvalidSearch => f.write_str("Search query is invalid or too long."),
        }
    }
}

impl std::error::Error for CredentialError {}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CredentialRecord {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub category: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct VaultDocument {
    schema_version: u32,
    records: Vec<CredentialRecord>,
}

impl std::fmt::Debug for CredentialRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialRecord")
            .field("id", &"[REDACTED]")
            .field("title", &"[REDACTED]")
            .field("username", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("url", &"[REDACTED]")
            .field("notes", &"[REDACTED]")
            .field("category", &"[REDACTED]")
            .field("tags", &"[REDACTED]")
            .field("favorite", &self.favorite)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl std::fmt::Debug for VaultDocument {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultDocument")
            .field("schema_version", &self.schema_version)
            .field(
                "records",
                &format_args!("[REDACTED; {} records]", self.records.len()),
            )
            .finish()
    }
}

impl Default for VaultDocument {
    fn default() -> Self {
        Self {
            schema_version: DOCUMENT_VERSION,
            records: Vec::new(),
        }
    }
}

impl VaultDocument {
    pub fn from_plaintext(plaintext: &[u8]) -> Result<Self, CredentialError> {
        // Early development vaults contained an authenticated empty payload. Treat
        // that exact legacy representation as an empty v1 logical document.
        if plaintext.is_empty() {
            return Ok(Self::default());
        }
        let document: Self =
            serde_json::from_slice(plaintext).map_err(|_| CredentialError::InvalidDocument)?;
        document.validate()?;
        Ok(document)
    }

    pub fn to_plaintext(&self) -> Result<Zeroizing<Vec<u8>>, CredentialError> {
        self.validate()?;
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|_| CredentialError::InvalidDocument)
    }

    pub fn records(&self) -> &[CredentialRecord] {
        &self.records
    }

    pub fn upsert(
        &mut self,
        mut record: CredentialRecord,
        now: u64,
    ) -> Result<(), CredentialError> {
        record.validate()?;
        if let Some(existing) = self.records.iter_mut().find(|item| item.id == record.id) {
            record.created_at = existing.created_at;
            record.updated_at = now;
            *existing = record;
            return Ok(());
        }
        if self.records.len() >= MAX_RECORDS {
            return Err(CredentialError::TooManyRecords);
        }
        if self.records.iter().any(|item| item.id == record.id) {
            return Err(CredentialError::DuplicateId);
        }
        record.created_at = now;
        record.updated_at = now;
        self.records.push(record);
        Ok(())
    }

    pub fn delete(&mut self, id: &str) -> Result<(), CredentialError> {
        let Some(index) = self.records.iter().position(|record| record.id == id) else {
            return Err(CredentialError::NotFound);
        };
        self.records.remove(index);
        Ok(())
    }

    pub fn find(&self, id: &str) -> Result<&CredentialRecord, CredentialError> {
        self.records
            .iter()
            .find(|record| record.id == id)
            .ok_or(CredentialError::NotFound)
    }

    pub fn search(&self, query: &str) -> Result<Vec<CredentialRecord>, CredentialError> {
        if query.chars().count() > MAX_SEARCH {
            return Err(CredentialError::InvalidSearch);
        }
        let query = query.trim().to_lowercase();
        let mut matches: Vec<_> = self
            .records
            .iter()
            .filter(|record| {
                query.is_empty()
                    || record.title.to_lowercase().contains(&query)
                    || record.username.to_lowercase().contains(&query)
                    || record.url.to_lowercase().contains(&query)
                    || record.category.to_lowercase().contains(&query)
                    || record.notes.to_lowercase().contains(&query)
                    || record
                        .tags
                        .iter()
                        .any(|tag| tag.to_lowercase().contains(&query))
            })
            .cloned()
            .collect();
        matches.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| b.updated_at.cmp(&a.updated_at))
        });
        Ok(matches)
    }

    fn validate(&self) -> Result<(), CredentialError> {
        if self.schema_version != DOCUMENT_VERSION {
            return Err(CredentialError::UnsupportedDocumentVersion);
        }
        if self.records.len() > MAX_RECORDS {
            return Err(CredentialError::TooManyRecords);
        }
        for (index, record) in self.records.iter().enumerate() {
            record.validate()?;
            if self.records[..index]
                .iter()
                .any(|other| other.id == record.id)
            {
                return Err(CredentialError::DuplicateId);
            }
        }
        Ok(())
    }
}

impl CredentialRecord {
    pub fn new(id: String, title: String) -> Self {
        Self {
            id,
            title,
            username: String::new(),
            password: String::new(),
            url: String::new(),
            notes: String::new(),
            category: String::new(),
            tags: Vec::new(),
            favorite: false,
            created_at: 0,
            updated_at: 0,
        }
    }

    pub fn validate(&self) -> Result<(), CredentialError> {
        if self.id.len() != 32 || !self.id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(CredentialError::InvalidId);
        }
        if self.title.trim().is_empty() {
            return Err(CredentialError::InvalidTitle);
        }
        if !self.url.is_empty()
            && !(self.url.starts_with("https://") || self.url.starts_with("http://"))
        {
            return Err(CredentialError::InvalidUrl);
        }
        for (field, value, max) in [
            ("title", self.title.as_str(), MAX_TITLE),
            ("username", self.username.as_str(), MAX_USERNAME),
            ("password", self.password.as_str(), MAX_PASSWORD),
            ("URL", self.url.as_str(), MAX_URL),
            ("notes", self.notes.as_str(), MAX_NOTES),
            ("category", self.category.as_str(), MAX_CATEGORY),
        ] {
            if value.chars().count() > max {
                return Err(CredentialError::FieldTooLong(field));
            }
        }
        if self.tags.len() > MAX_TAGS {
            return Err(CredentialError::TooManyTags);
        }
        for tag in &self.tags {
            if tag.trim().is_empty() || tag.chars().count() > MAX_TAG {
                return Err(CredentialError::InvalidTag);
            }
        }
        Ok(())
    }
}

pub fn generate_credential_id() -> Result<String, CredentialError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| CredentialError::RandomnessUnavailable)?;
    let mut id = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut id, "{byte:02x}");
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(title: &str) -> CredentialRecord {
        CredentialRecord::new("0123456789abcdef0123456789abcdef".into(), title.into())
    }

    #[test]
    fn versioned_document_round_trips_records_and_sensitive_metadata() {
        let mut document = VaultDocument::default();
        let mut item = record("Email account");
        item.username = "person@example.test".into();
        item.password = "private-secret".into();
        item.url = "https://example.test".into();
        item.notes = "recovery phrase stored offline".into();
        item.category = "Personal".into();
        item.tags = vec!["mail".into(), "important".into()];
        item.favorite = true;
        document.upsert(item, 100).unwrap();
        let plaintext = document.to_plaintext().unwrap();
        assert!(
            plaintext
                .windows(b"private-secret".len())
                .any(|part| part == b"private-secret")
        );
        let restored = VaultDocument::from_plaintext(&plaintext).unwrap();
        assert_eq!(restored.records()[0].password, "private-secret");
        assert_eq!(restored.records()[0].created_at, 100);
        assert!(restored.records()[0].favorite);
    }

    #[test]
    fn migrates_legacy_authenticated_empty_payload_to_empty_v1_document() {
        let document = VaultDocument::from_plaintext(&[]).unwrap();
        assert!(document.records().is_empty());
        assert!(!document.to_plaintext().unwrap().is_empty());
    }

    #[test]
    fn rejects_unknown_schema_versions_and_duplicate_ids() {
        let unknown = br#"{"schema_version":99,"records":[]}"#;
        assert_eq!(
            VaultDocument::from_plaintext(unknown).unwrap_err(),
            CredentialError::UnsupportedDocumentVersion
        );
        let duplicate = format!(
            "{{\"schema_version\":1,\"records\":[{},{}]}}",
            serde_json::to_string(&record("one")).unwrap(),
            serde_json::to_string(&record("two")).unwrap()
        );
        assert_eq!(
            VaultDocument::from_plaintext(duplicate.as_bytes()).unwrap_err(),
            CredentialError::DuplicateId
        );
    }

    #[test]
    fn validates_limits_and_required_fields() {
        let mut item = record("  ");
        assert_eq!(item.validate().unwrap_err(), CredentialError::InvalidTitle);
        item.title = "Valid".into();
        item.password = "x".repeat(MAX_PASSWORD + 1);
        assert_eq!(
            item.validate().unwrap_err(),
            CredentialError::FieldTooLong("password")
        );
    }

    #[test]
    fn supports_crud_search_favorites_and_preserves_creation_time() {
        let mut document = VaultDocument::default();
        let mut first = record("Mail");
        first.username = "user@example.test".into();
        first.tags = vec!["work".into()];
        document.upsert(first, 10).unwrap();
        let mut second =
            CredentialRecord::new("abcdef0123456789abcdef0123456789".into(), "Bank".into());
        second.favorite = true;
        document.upsert(second, 20).unwrap();
        assert_eq!(document.search("EXAMPLE").unwrap().len(), 1);
        assert_eq!(document.search("work").unwrap().len(), 1);
        assert_eq!(document.search("").unwrap()[0].title, "Bank");
        let mut with_notes = document
            .find("0123456789abcdef0123456789abcdef")
            .unwrap()
            .clone();
        with_notes.notes = "recovery information".into();
        document.upsert(with_notes, 15).unwrap();
        assert_eq!(document.search("recovery").unwrap().len(), 1);
        let mut edit = document
            .find("0123456789abcdef0123456789abcdef")
            .unwrap()
            .clone();
        edit.title = "Personal mail".into();
        document.upsert(edit, 30).unwrap();
        assert_eq!(
            document
                .find("0123456789abcdef0123456789abcdef")
                .unwrap()
                .created_at,
            10
        );
        assert_eq!(
            document
                .find("0123456789abcdef0123456789abcdef")
                .unwrap()
                .updated_at,
            30
        );
        document.delete("abcdef0123456789abcdef0123456789").unwrap();
        assert_eq!(document.records().len(), 1);
    }

    #[test]
    fn credential_document_is_encrypted_before_vault_persistence_and_reopens() {
        use crate::{VaultSession, create_envelope, load_envelope, save_envelope};
        use tempfile::tempdir;

        let mut document = VaultDocument::default();
        let mut item = record("Private mailbox");
        item.password = "credential-secret-value".into();
        item.username = "private-user@example.test".into();
        item.notes = "sensitive account notes".into();
        document.upsert(item, 100).unwrap();
        let plaintext = document.to_plaintext().unwrap();
        let (session, initial_envelope) =
            VaultSession::create(b"correct horse battery staple", &plaintext).unwrap();
        assert!(
            !initial_envelope
                .windows(b"credential-secret-value".len())
                .any(|part| part == b"credential-secret-value")
        );
        assert!(
            !initial_envelope
                .windows(b"Private mailbox".len())
                .any(|part| part == b"Private mailbox")
        );

        let directory = tempdir().unwrap();
        let path = directory.path().join("vault.nqpw");
        create_envelope(&path, &initial_envelope).unwrap();
        let stored = load_envelope(&path).unwrap();
        let opened = session.open(&stored).unwrap();
        let mut restored = VaultDocument::from_plaintext(&opened).unwrap();
        let mut edited = restored
            .find("0123456789abcdef0123456789abcdef")
            .unwrap()
            .clone();
        edited.favorite = true;
        restored.upsert(edited, 200).unwrap();
        let updated_plaintext = restored.to_plaintext().unwrap();
        let updated_envelope = session.seal(&updated_plaintext).unwrap();
        assert!(
            !updated_envelope
                .windows(b"credential-secret-value".len())
                .any(|part| part == b"credential-secret-value")
        );
        save_envelope(&path, &updated_envelope).unwrap();

        let reopened = load_envelope(&path).unwrap();
        let authenticated = session.open(&reopened).unwrap();
        let final_document = VaultDocument::from_plaintext(&authenticated).unwrap();
        assert_eq!(
            final_document.records()[0].password,
            "credential-secret-value"
        );
        assert!(final_document.records()[0].favorite);
        assert_eq!(final_document.records()[0].updated_at, 200);
    }

    #[test]
    fn debug_output_never_contains_credential_secrets_or_metadata() {
        let mut item = record("private-title");
        item.username = "private-user".into();
        item.password = "private-password".into();
        item.notes = "private-notes".into();
        let rendered = format!("{item:?}");
        for secret in [
            "private-title",
            "private-user",
            "private-password",
            "private-notes",
        ] {
            assert!(!rendered.contains(secret));
        }
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_unsafe_credential_url_schemes() {
        let mut item = record("Website");
        item.url = "javascript:alert(1)".into();
        assert_eq!(item.validate().unwrap_err(), CredentialError::InvalidUrl);
        item.url = "https://example.test".into();
        assert!(item.validate().is_ok());
    }

    #[test]
    fn generated_ids_are_unique_and_fixed_width() {
        let first = generate_credential_id().unwrap();
        let second = generate_credential_id().unwrap();
        assert_eq!(first.len(), 32);
        assert_ne!(first, second);
    }
}
