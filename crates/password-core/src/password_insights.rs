//! Local-only password quality and reuse analysis.
//!
//! This module never persists or emits password values. Results contain only
//! strength classifications, record identifiers, and reuse flags.

use serde::Serialize;
use std::collections::HashMap;

use crate::CredentialRecord;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordStrength {
    NotSet,
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PasswordAssessment {
    pub strength: PasswordStrength,
    pub reused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialPasswordInsight {
    pub id: String,
    pub strength: PasswordStrength,
    pub reused: bool,
}

/// Estimate password quality locally. This is guidance, not a cryptographic proof.
pub fn assess_password_strength(password: &str) -> PasswordStrength {
    if password.is_empty() {
        return PasswordStrength::NotSet;
    }

    const COMMON: &[&str] = &[
        "password",
        "password1",
        "password123",
        "123456",
        "123456789",
        "12345678",
        "qwerty",
        "qwerty123",
        "admin",
        "letmein",
        "welcome",
        "iloveyou",
        "abc123",
        "monkey",
        "dragon",
        "111111",
        "123123",
        "changeme",
        "football",
        "master",
        "login",
        "sunshine",
    ];
    if COMMON
        .iter()
        .any(|candidate| password.eq_ignore_ascii_case(candidate.trim()))
        || contains_ascii_case_insensitive(password, b"password")
        || has_obvious_sequence(password)
    {
        return PasswordStrength::Weak;
    }

    let length = password.chars().count();
    if length < 8 {
        return PasswordStrength::Weak;
    }
    if has_at_most_two_unique_characters(password) {
        return PasswordStrength::Weak;
    }

    let mut classes = 0;
    classes += usize::from(password.chars().any(|ch| ch.is_ascii_lowercase()));
    classes += usize::from(password.chars().any(|ch| ch.is_ascii_uppercase()));
    classes += usize::from(password.chars().any(|ch| ch.is_ascii_digit()));
    classes += usize::from(password.chars().any(|ch| !ch.is_ascii_alphanumeric()));

    let mut score = match length {
        0..=7 => 0,
        8..=11 => 0,
        12..=15 => 1,
        16..=19 => 2,
        _ => 3,
    };
    score += match classes {
        0..=1 => 0,
        2..=3 => 1,
        _ => 2,
    };
    match score {
        0..=1 => PasswordStrength::Weak,
        2 => PasswordStrength::Fair,
        3 => PasswordStrength::Strong,
        _ => PasswordStrength::VeryStrong,
    }
}

fn has_at_most_two_unique_characters(password: &str) -> bool {
    let mut chars = password.chars();
    let Some(first) = chars.next() else {
        return true;
    };
    let mut second = None;
    for character in chars {
        if character != first && Some(character) != second {
            if second.is_some() {
                return false;
            }
            second = Some(character);
        }
    }
    true
}

fn contains_ascii_case_insensitive(value: &str, needle: &[u8]) -> bool {
    value
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn has_obvious_sequence(password: &str) -> bool {
    let bytes = password.as_bytes();
    if bytes.len() >= 3 {
        for window in bytes.windows(3) {
            let repeated = window.iter().all(|byte| *byte == window[0]);
            let alphanumeric = window.iter().all(u8::is_ascii_alphanumeric);
            let ascending = alphanumeric
                && window
                    .windows(2)
                    .all(|pair| pair[1] == pair[0].saturating_add(1));
            let descending = alphanumeric
                && window
                    .windows(2)
                    .all(|pair| pair[0] == pair[1].saturating_add(1));
            if repeated || ascending || descending {
                return true;
            }
        }
    }
    false
}

/// Analyze every saved record without returning or logging any password value.
pub fn analyze_credentials(records: &[CredentialRecord]) -> Vec<CredentialPasswordInsight> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for record in records {
        if !record.password.is_empty() {
            *counts.entry(record.password.as_str()).or_default() += 1;
        }
    }

    records
        .iter()
        .map(|record| CredentialPasswordInsight {
            id: record.id.clone(),
            strength: assess_password_strength(&record.password),
            reused: !record.password.is_empty()
                && counts
                    .get(record.password.as_str())
                    .copied()
                    .unwrap_or_default()
                    > 1,
        })
        .collect()
}

/// Assess an unsaved candidate against the currently unlocked local records.
pub fn assess_candidate(
    password: &str,
    records: &[CredentialRecord],
    exclude_record_id: Option<&str>,
) -> PasswordAssessment {
    PasswordAssessment {
        strength: assess_password_strength(password),
        reused: !password.is_empty()
            && records.iter().any(|record| {
                Some(record.id.as_str()) != exclude_record_id && record.password == password
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str, password: &str) -> CredentialRecord {
        let mut record = CredentialRecord::new(id.repeat(32), "Test entry".into());
        record.password = password.into();
        record
    }

    #[test]
    fn classifies_empty_weak_fair_strong_and_very_strong_passwords() {
        assert_eq!(assess_password_strength(""), PasswordStrength::NotSet);
        assert_eq!(assess_password_strength("123456"), PasswordStrength::Weak);
        assert_eq!(
            assess_password_strength("Password123!"),
            PasswordStrength::Weak
        );
        assert_eq!(
            assess_password_strength("Password!"),
            PasswordStrength::Weak
        );
        assert_ne!(assess_password_strength("Ab1!cd2@"), PasswordStrength::Weak);
        assert_eq!(
            assess_password_strength("Summer!2026"),
            PasswordStrength::Fair
        );
        assert_eq!(
            assess_password_strength("Blue!7Oak#42"),
            PasswordStrength::Strong
        );
        assert_eq!(
            assess_password_strength("violet-forest-copper-meteor-72!"),
            PasswordStrength::VeryStrong
        );
    }

    #[test]
    fn detects_repeated_and_sequential_patterns() {
        assert_eq!(
            assess_password_strength("aaaaaaaaaa"),
            PasswordStrength::Weak
        );
        assert_eq!(
            assess_password_strength("abcdeXYZ!"),
            PasswordStrength::Weak
        );
        assert_eq!(
            assess_password_strength("987654321!"),
            PasswordStrength::Weak
        );
    }

    #[test]
    fn detects_exact_reuse_only_inside_the_supplied_vault_records() {
        let records = vec![
            record("0", "same-secret"),
            record("1", "same-secret"),
            record("2", "Same-secret"),
            record("3", ""),
        ];
        let insights = analyze_credentials(&records);
        assert!(insights[0].reused);
        assert!(insights[1].reused);
        assert!(!insights[2].reused);
        assert!(!insights[3].reused);
        assert!(assess_candidate("same-secret", &records, None).reused);
        assert!(assess_candidate("same-secret", &records, Some("0".repeat(32).as_str())).reused);
        assert!(
            !assess_candidate("same-secret", &records[..1], Some("0".repeat(32).as_str())).reused
        );
        assert!(!assess_candidate("not-saved-here", &records, None).reused);
        assert!(!assess_candidate("", &records, None).reused);
    }

    #[test]
    fn insight_results_and_debug_output_never_contain_password_values() {
        let records = vec![record("a", "unique-private-value")];
        let insights = analyze_credentials(&records);
        let rendered = format!("{insights:?}");
        assert!(!rendered.contains("unique-private-value"));
        let serialized = serde_json::to_string(&insights).unwrap();
        assert!(!serialized.contains("unique-private-value"));
        assert!(serialized.contains("\"id\""));
        assert!(serialized.contains("\"strength\""));
    }
}
