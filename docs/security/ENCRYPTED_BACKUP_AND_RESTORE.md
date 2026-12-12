# Independent encrypted backup and restore

**Scope:** NEXUS-Q Password 0.1.0, issue #6. This is an implementation specification, not an independent security audit.

## NQBK v1 format

Backups use a separate binary container with magic `NQBK`, version `1`, and the same fixed 66-byte field layout as the NQPW v1 header. The format is deliberately not an NQPW vault envelope and cannot be opened as one.

- KDF: Argon2id v1.3, 64 MiB memory, 3 iterations, parallelism 1, 32-byte output.
- Salt: fresh 16-byte OS-CSPRNG value for every backup.
- Cipher: XChaCha20-Poly1305 with a fresh 24-byte OS-CSPRNG nonce and 16-byte tag.
- Associated data: the complete 66-byte NQBK header, including magic, version, algorithms, KDF parameters, salt, nonce, and ciphertext length.
- Maximum total container size: 64 MiB. The parser validates exact lengths and accepts only the fixed NQBK v1 KDF profile (64 MiB, 3 iterations, parallelism 1) before deriving a key; untrusted headers cannot raise the KDF cost.
- Backup password: a separate user-supplied secret, 12–1024 UTF-8 bytes. Users should choose a different secret from the vault master password. It is never retained. Password bytes are used literally; no Unicode normalization is applied.

The backup plaintext is a complete validated logical `VaultDocument` snapshot. Credential metadata and secret fields are all encrypted. No plaintext temporary backup is created.

## Export

1. Require an unlocked vault and enforce its backend inactivity deadline.
2. Read and authenticate the current NQPW envelope using the active in-memory session key.
3. Validate the complete logical document and serialize a canonical snapshot.
4. Derive a separate backup key from the user-supplied backup password and a fresh random backup salt.
5. Encrypt with a fresh nonce and authenticated NQBK header.
6. Publish only the NQBK ciphertext using same-directory atomic replacement. Unix files are mode `0600`; Windows uses the existing write-through publication path.

The backup destination must be separate from the live vault path. The native save dialog lets the user choose the destination. The backup password is confirmed before export.

## Restore

1. Require an unlocked destination vault and enforce its backend inactivity deadline.
2. Read a bounded NQBK file without following symbolic links/reparse points.
3. Validate format, version, algorithms, KDF bounds, declared length, and exact file length.
4. Authenticate and decrypt using the independent backup password. Wrong passwords, modified headers/ciphertext, truncation, and trailing data fail closed.
5. Parse and validate the entire logical `VaultDocument`, including schema version, record count, field limits, URLs, and duplicate identifiers.
6. Canonicalize the validated document, encrypt it with the currently unlocked vault session (therefore the existing vault master password remains unchanged), then atomically replace the live NQPW file.
7. If publication outcome is uncertain, discard the in-memory session and require reopening the vault to establish the committed state.

No vault file is changed until the backup has authenticated and the complete logical schema has validated. A failed password, malformed file, or invalid document leaves the existing vault untouched.

## Recovery instructions

- Unlock the destination NEXUS-Q Password vault before restoring.
- Open **Backups → Restore encrypted backup**, select the `.nqbk` file, and enter the backup password created at export time.
- Confirm the replacement warning. The current vault contents are replaced; its master password remains unchanged.
- If authentication or validation fails, keep the original vault and verify the selected file and backup password. Do not edit the backup bytes manually.
- Store the `.nqbk` file and its independent password separately. Anyone who obtains both can access all backed-up credentials.
- If the backup password is lost, the backup cannot be decrypted. NEXUS-Q Password does not escrow or recover it.
- Keep multiple known-good backups and verify a restore before relying on a backup as the only recovery copy.

## Limitations

Atomic publication protects against torn destination files but cannot guarantee durability against faulty storage hardware, controller caches, filesystem defects, or abrupt power loss. Zeroization of plaintext and password buffers is best-effort and cannot erase copies made by the OS, WebView, swap, or crash dumps. A backup is sensitive data even though it is encrypted. The feature has not received an independent external security audit.
