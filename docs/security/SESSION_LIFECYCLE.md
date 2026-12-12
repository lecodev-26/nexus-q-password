# Master-password and vault session lifecycle

**Scope:** NEXUS-Q Password 0.1.0, issue #2. This document describes the current Rust/Tauri implementation; it is not an independent security audit.

## Secret ownership

- The master password is accepted only as an argument to the create, unlock, and password-change commands. Tauri command parameters use `Zeroizing<String>` and the byte buffer passed to the crypto core is also wrapped in `Zeroizing`.
- The frontend holds the password only while the user is completing the relevant form and clears the bound fields in each command's `finally` path. Password values and derived keys are not written to localStorage, sessionStorage, preferences, or the vault file.
- `VaultSession` has no serialization implementation. Its derived 32-byte key is held in `Zeroizing` memory inside a non-serializable `KeyMaterial`; it is not stored in persistent storage.
- Zeroization is best-effort. It cannot guarantee erasure of copies made by the runtime, operating system, compiler, swap, or crash-dump mechanisms.

## State transitions

- **Create:** validate the new master password, derive a key, encrypt the initial payload, and publish the complete envelope with no-replace semantics. The session becomes active only after successful publication.
- **Unlock:** load the bounded envelope and authenticate/decrypt it with the supplied password. No session is returned on wrong password or malformed/tampered input. Decrypted bytes are held in a zeroizing buffer.
- **Lock:** remove the session from the Rust runtime, explicitly call `VaultSession::lock`, discard the key material, and clear the activity timestamp. Sensitive session methods reject operations after lock.
- **Password change:** prepare a new envelope and key without mutating the active session; atomically persist the envelope; only then commit the new key into the active session. A stale or locked session cannot accept a pending password-change token.
- **Uncertain persistence outcome:** if the storage layer reports `CommitOutcomeUncertain`, the new envelope may already be visible. The runtime therefore discards the old session and requires the user to reopen the vault with the old or new password to establish which envelope was committed. It must not claim that the old password definitely remains active.

## Command boundary

The Tauri runtime serializes vault state behind a mutex. Sensitive commands must check the session inside Rust, while holding that state lock; frontend visibility or navigation state is never authorization. New commands that read or mutate decrypted vault data must reject a missing/locked session and update activity only after successful authenticated work.

## Validation

The current test coverage includes:

- create, unlock, and reopen using the same master password;
- wrong password fails authentication and does not return a session;
- lock invalidates open, seal, and password-change preparation;
- password-change key rotation occurs only after persistence is requested by the caller;
- pending changes cannot reactivate a locked session or be committed to a different session;
- idle timeout removes the session;
- an uncertain password-change commit discards the in-memory session.

The desktop integration also runs native Windows ACL/storage tests separately under issue #1. Logical vault-document/schema validation remains a consumer-layer prerequisite before real credential records are enabled.
