# NQPW v1 security review — issue #1

**Review type:** internal implementation review
**Scope:** NQPW v1 envelope encoding, parser, Argon2id parameter validation, XChaCha20-Poly1305 authentication, encrypted-file persistence, and associated tests
**Status:** implementation review recorded; native cross-platform CI and an independent external review remain gates before real credential storage is enabled

## Reviewed properties

- The v1 header is fixed at 66 bytes and uses explicit big-endian integer encoding. The entire header is supplied as AEAD associated data.
- The parser rejects unsupported versions and algorithms, nonzero reserved fields, invalid key lengths, out-of-range Argon2id parameters, inconsistent ciphertext lengths, truncation, trailing bytes, and oversized containers before deriving a key.
- Argon2id uses the documented v1.3 profile and bounded memory/iteration/parallelism parameters. Password bytes are treated literally; normalization is an application-layer policy.
- XChaCha20-Poly1305 authenticates before plaintext is returned. Derived keys and returned plaintext buffers use `Zeroizing`.
- Salt and nonce are generated from the OS CSPRNG for every seal operation.
- Storage accepts ciphertext envelopes, enforces the 64 MiB bound, reads without following symlinks/reparse points on supported platforms, and stages writes in the destination directory.
- Initial creation uses an exclusive staging file and a platform-specific no-replace publication primitive. Unsupported platforms fail closed. Existing vaults are not overwritten by create.
- Unix staging files are owner-only (`0600`); Unix parent directories are synced after publication.
- Save errors distinguish an uncertain commit outcome from a confirmed pre-publication validation error. Initial-create directory-sync failures are reported as published-but-not-durable.

## Findings and disposition

| Finding | Disposition |
| --- | --- |
| Initial vault creation previously wrote directly to the destination | Fixed in the preceding persistence commit: exclusive same-directory staging, file sync, and atomic no-replace publication |
| A directory sync can fail after a successful initial-create rename | Addressed with `PublishedButNotDurable`; callers are told the complete destination already exists and must not blindly retry |
| Atomic replacement can return an error after the rename if the final Unix directory sync fails | Addressed conservatively with `CommitOutcomeUncertain`; callers must inspect/reopen the destination before retrying |
| Windows replacement does not preserve file-specific ACLs and does not sync the parent directory | The desktop integration now applies and verifies a protected per-user DACL on the application-data directory and existing vault file; new staged files inherit the directory policy. Power-loss characterization remains an explicit product/release decision |
| Windows/macOS native behavior had not been exercised in the development environment | Added PR CI matrix to run Password Core tests and Clippy natively on Linux, Windows, and macOS; merge is gated on successful results supplied by the repository owner |

No additional correctness defect was identified in this internal review. This is not a formal proof, penetration test, or independent third-party cryptographic audit.

## Verification required before merge

- All Password Core tests pass on Linux, Windows, and macOS in the PR workflow.
- Native platform Clippy and formatting checks pass.
- The Windows vault-directory ACL runtime test passes on a native Windows runner.
- Desktop build matrix succeeds for supported Linux, Windows, and macOS targets.
- The repository owner confirms the PR workflow result; this review does not inspect or monitor CI runs.

## Windows application-data directory assessment

The desktop integration resolves the vault path from Tauri's `app_data_dir` and applies mode `0700` on Unix. On Windows, a missing application-data directory is created with the protected DACL in the `CreateDirectoryW` call itself; an existing directory is hardened and verified before any vault operation. The policy grants full access only to the current process user, Local System, and local Administrators; broad principals and additional ACEs cause a fail-closed error. This replaces reliance on the parent profile's inherited ACL.

The Windows storage path has two separate properties that must not be conflated:

- **Access control:** the desktop integration sets and reads back the `app_data_dir` DACL before vault operations. Existing `vault.nqpw` files receive their own protected DACL, while newly created and replacement staging files inherit the directory policy. The Windows ACL/storage integration test verifies the exact directory DACL, ACL inheritance after create and replacement, and explicit hardening of an existing vault file; an installed Tauri deployment still needs an end-to-end GUI smoke test on a supported Windows installation.
- **Crash durability:** NQPW no longer uses the generic `atomic-write-file` Windows replacement path. It syncs the same-directory staging file and calls `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH` for saves, and `MOVEFILE_WRITE_THROUGH` for initial creation. This asks Windows to wait until the move is flushed to disk. It is not an absolute guarantee against faulty hardware, controller caches, or filesystem defects; validation on native Windows and an installed-app smoke test remain required.

The PR's Windows CI job runs the core tests and Clippy, including native Windows save-replacement and initial-create tests. The desktop Windows runner also executes an ACL/storage integration test that creates the protected directory, creates a vault through the real Windows no-replace publication path, verifies inherited ACLs, replaces the vault through the write-through path, reloads the replacement, checks that no staging file remains, and verifies the protected ACL applied to an existing vault on the next access. Separate negative tests verify fail-closed behavior for a regular file used as the app-data directory and a directory used as the vault file. The same job builds the Windows installer target. These checks exercise the native filesystem APIs but are not destructive power-loss or storage-hardware fault-injection tests, and they do not launch an installed Tauri GUI. An installed Tauri application smoke test remains outstanding.

## Remaining security gate

Do not enable real credential storage or describe NQPW v1 as independently audited until the native Windows ACL and write-through storage tests pass, an installed Tauri application smoke test is complete, and an independent security reviewer has examined the implementation and threat model. The actual Tauri application-data directory is checked and hardened at runtime before vault operations. Logical vault-document/schema validation remains the responsibility of the consuming layer and must be completed before credential records are enabled.
