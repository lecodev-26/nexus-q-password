# Local password quality and reuse indicators

## Scope

Password quality and exact-reuse analysis run only against values already held by the unlocked local vault. The feature has no network client, online reputation lookup, telemetry event, or remote password-checking service.

The Rust core returns only:
- A coarse quality classification (not_set, weak, fair, strong, or very_strong).
- The credential record ID associated with a saved result.
- A boolean indicating whether the exact non-empty password occurs in more than one record.

Password values are never included in insight results, serialized response objects, or diagnostic formatting. Reuse comparison is exact and case-sensitive; empty passwords are excluded. Similar-but-not-identical passwords are not treated as reused.

## Quality estimate

The local heuristic considers length, character classes, distinct characters, a small list of widely known weak values, repeated-character runs, and short ascending/descending ASCII sequences. It is intentionally a user-facing estimate, not a formal entropy calculation, password-cracking simulation, breach check, or cryptographic guarantee.

The classification is computed in the Rust core. The UI displays it as estimated quality and should not present it as a definitive security score.

## Data flow and lifecycle

- Saved-record insights are computed from the authenticated VaultDocument after the backend confirms the vault is unlocked.
- Candidate assessment receives the candidate through the local Tauri command boundary and compares it only with records in that same unlocked vault.
- The backend returns classification/reuse metadata only; it does not return candidate or saved password values as part of the assessment response.
- The frontend does not persist quality results. It clears them together with credential UI state when the vault locks.
- The feature does not send passwords to websites, cloud services, analytics, logs, or telemetry.
- Analysis is read-only and does not modify the encrypted vault document.

## Limitations

This is deliberately lightweight guidance. It does not use a large breached-password corpus, site-specific password rules, a password-strength service, or a full password-guessing model. A password classified as strong can still be compromised, phished, or exposed elsewhere. Unique passwords generated and stored in the vault remain preferable to reused passwords.

Memory cleanup remains best-effort: values are already present in the unlocked vault document and frontend editor state, and ordinary runtime, serialization, IPC, or operating-system copies cannot be guaranteed to be erased.
