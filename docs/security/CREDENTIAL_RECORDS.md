# Encrypted credential records — schema v1

**Status:** implementation baseline for issue #3. Credential records are stored only inside the authenticated NQPW v1 encrypted payload. This document is not an independent security audit.

## Logical document

The decrypted payload is a UTF-8 JSON object with `schema_version: 1` and a `records` array. Unknown JSON fields are rejected. Unknown schema versions are rejected rather than silently interpreted or downgraded. The exact complete document is encrypted as the NQPW payload; titles, usernames, passwords, URLs, notes, categories, tags, favorites, identifiers and timestamps are not placed in the public NQPW header.

Each record contains:

| Field | Type | Limit / behavior |
|---|---|---|
| `id` | string | 32 hexadecimal characters from the OS CSPRNG |
| `title` | string | Required, 1–120 characters |
| `username` | string | Up to 512 characters |
| `password` | string | Up to 4,096 characters |
| `url` | string | Up to 2,048 characters; empty or HTTP(S) only |
| `notes` | string | Up to 8,192 characters |
| `category` | string | Up to 64 characters |
| `tags` | string array | Up to 20 tags, each 1–32 characters |
| `favorite` | boolean | Defaults to false |
| `created_at` | unsigned Unix seconds | Set by the Rust core on create; preserved on edit |
| `updated_at` | unsigned Unix seconds | Updated by the Rust core on each edit |

The document is bounded to 10,000 records and the existing 64 MiB encrypted-container limit. The current schema intentionally has no custom fields or attachments.

## Operations

- Create/edit validates all fields and serializes the complete document. The Rust backend seals it with a fresh nonce and atomically replaces the encrypted vault file.
- Read/list/search requires an active Rust `VaultSession`; search covers title, username, URL, notes, category and tags, but never searches passwords.
- Favorite changes are ordinary authenticated document updates.
- Delete removes the record from the next complete encrypted snapshot.
- Every sensitive operation checks the active session while holding the runtime mutex. A storage error with uncertain publication locks and discards the in-memory session.
- Legacy development vaults with an authenticated empty payload are interpreted as an empty schema-v1 document. Any non-empty malformed or unsupported document fails closed.

## Memory handling

`VaultDocument` and `CredentialRecord` zeroize their owned fields on drop. Serialized plaintext is held in a `Zeroizing<Vec<u8>>` buffer. Search results cross Tauri IPC only while the vault is unlocked and are held in frontend memory for rendering; the frontend clears record state and reveal state when explicit or automatic locking is observed. No record data is written to browser storage, logs, or plaintext files.

Zeroization is best-effort and cannot erase copies made by the runtime, WebView, operating system, swap, crash dumps, or other processes running as the same user. The UI masks passwords by default and only reveals them on explicit user action.
