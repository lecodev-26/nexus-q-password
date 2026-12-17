# NQPW encrypted vault container — version 1

**Status:** frozen implementation profile for v1, used by the ready-for-personal-use `0.1.0` application. This is an engineering implementation and internal security review, not an independent third-party audit or a guarantee against every threat. Any incompatible change requires a new format version.

## Canonical binary encoding

All integers are unsigned big-endian. The header is exactly 66 bytes; there are no optional fields, padding, extensions, or trailing bytes in v1.

| Offset | Size | Field | Required value / encoding |
| ---: | ---: | --- | --- |
| 0 | 4 | Magic | ASCII `NQPW` |
| 4 | 1 | Format version | `1` |
| 5 | 1 | KDF identifier | `1` = Argon2id |
| 6 | 1 | AEAD identifier | `1` = XChaCha20-Poly1305 |
| 7 | 1 | Reserved | `0` |
| 8 | 4 | Argon2 memory | KiB, big-endian |
| 12 | 4 | Argon2 iterations | unsigned big-endian |
| 16 | 1 | Argon2 parallelism | lanes |
| 17 | 1 | Derived key length | exactly `32` bytes |
| 18 | 16 | Salt | OS-CSPRNG random bytes |
| 34 | 24 | XChaCha20 nonce | OS-CSPRNG random bytes |
| 58 | 8 | Ciphertext length | includes the 16-byte AEAD tag |
| 66 | variable | Ciphertext | encrypted payload followed by AEAD tag |

The complete container is limited to 64 MiB (67,108,864 bytes), including the 66-byte header and 16-byte tag. The plaintext limit is therefore 67,108,782 bytes. Empty plaintext is valid at the envelope layer; the logical vault schema must reject an empty or invalid vault document before accepting it as a usable vault.

## Supported cryptographic profile

- KDF: Argon2id, version 1.3 (`0x13`), 32-byte output.
- Default KDF parameters: 65,536 KiB memory, 3 iterations, parallelism 1.
- Accepted bounds: memory 32,768–262,144 KiB; iterations 2–6; parallelism 1–4; memory must be at least `8 × parallelism` KiB.
- AEAD: XChaCha20-Poly1305 with a 24-byte nonce and 16-byte tag.
- Password input: 1–1,024 bytes. The UI must define and consistently enforce its Unicode normalization policy before calling the core; the core treats password bytes literally and performs no normalization.
- Randomness: OS CSPRNG only. Generate a fresh salt and nonce for every seal operation.

Readers must validate the total input size, exact header size, magic, version, algorithm identifiers, reserved byte, key length, KDF bounds, declared ciphertext length, and exact total file length before running Argon2id. No header value may cause an unbounded allocation or KDF operation. Unknown versions and algorithm identifiers fail closed.

## Authentication and failure behavior

The exact 66 header bytes are AEAD associated data. A change to any header field must therefore fail authentication (or be rejected earlier as malformed/unsupported/unsafe). The ciphertext length must equal the actual bytes after the header, and trailing data is forbidden. No plaintext is returned unless AEAD authentication succeeds. The caller must additionally validate the complete decrypted logical-vault schema before making it available to the application.

Wrong password and authenticated-data/ciphertext tampering return a generic authentication error. Malformed input, unsupported versions/algorithms, unsafe KDF parameters, and excessive sizes return bounded non-secret errors. Never include password, plaintext, key, salt/nonce contents, or vault data in logs or error strings.

## Save and migration requirements

A save serializes a complete validated snapshot, seals it with a fresh salt and nonce, and writes only ciphertext. On Unix (including macOS), replacement uses `atomic-write-file` with same-directory staging, staged-file `sync_all`, descriptor-relative rename, and containing-directory sync. On Windows, NQPW uses its own same-directory staging path, calls `sync_all` on the staged file, then publishes it with `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`. The write-through flag asks Windows not to return until the move has been flushed to disk. This strengthens the durability request but cannot guarantee behavior against faulty hardware, controller caches, or filesystem defects. A Windows replacement error is reported as outcome-uncertain; callers must inspect/reopen the destination before retrying rather than assume the old file remains. On Unix, if the final parent-directory sync fails after rename, the operation likewise returns an outcome-uncertain error because the complete new envelope may already be visible.

Initial creation uses an exclusive same-directory staging file, syncs its complete ciphertext, and publishes it with a platform no-replace rename (`renameat2(RENAME_NOREPLACE)` on Linux/Android, `renamex_np(RENAME_EXCL)` on macOS, and `MoveFileExW(MOVEFILE_WRITE_THROUGH)` without replacement flags on Windows). Platforms without a supported no-replace primitive fail closed. On Unix, the staging file is created as `0600`, and the containing directory is synced after publication. If that directory sync fails, initial creation returns a distinct published-but-not-durable error: the complete destination already exists, but power-loss durability could not be confirmed. On Windows, write-through asks the OS to wait until the move is flushed to disk. Callers must not retry creation as though nothing was written after an uncertain result.

The temporary file is set to mode `0600` on Unix before ciphertext is written. On Windows, the temporary file inherits the destination directory's ACL; the application must use a private per-user directory and verify its ACL policy on supported Windows versions. Existing symbolic-link destinations are rejected; reads use no-follow semantics on Unix and open reparse points without following them on Windows, then require a regular file. Reads are bounded to 64 MiB before and during allocation. On failure, preserve the last known-good vault and clean up temporary files when normal error unwinding is possible. Abrupt process termination may leave a named staging file before publication; it does not expose a partially written destination. A staging file contains ciphertext only. Do not silently fall back to delete-then-rename because that creates a data-loss window.

The caller must provide an existing, application-owned destination directory with appropriately restrictive directory permissions. Atomic replacement and no-replace creation protect file contents from torn writes; they do not defend against a hostile process that can modify the containing directory concurrently. On Windows, initial creation inherits the private directory's ACL, and both initial publication and replacement request `MOVEFILE_WRITE_THROUGH`. This is an OS-level durability request, not an absolute guarantee against faulty hardware, controller caches, or filesystem defects. The recorded CI workflow runs the Password Core test suite and Clippy natively on Linux, Windows, and macOS. Native Windows storage/ACL integration tests and desktop build validation are recorded as passing in the documented CI baseline. Linux AppImage packaging and desktop launch smoke testing have also been completed. Installed GUI smoke testing on Windows and macOS and destructive power-loss testing are not claimed as completed.

No migration from an earlier NQPW format exists because v1 is the first format. The parser tests explicitly reject unknown versions; this is the v1 migration-safety test (no implicit interpretation or rewrite). A future format version must get an explicit parser and migration path. Migration decrypts and validates the old format, then writes a new authenticated container using a fresh salt and nonce. Preserve the original until the new file has been fully written, flushed, and verified. Never silently rewrite on open. Chunked encryption is out of scope for v1.
