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
| Windows replacement does not preserve file-specific ACLs and does not sync the parent directory | Documented limitation; security depends on a private per-user parent directory. ACL verification and power-loss characterization remain release gates |
| Windows/macOS native behavior had not been exercised in the development environment | Added PR CI matrix to run Password Core tests and Clippy natively on Linux, Windows, and macOS; merge is gated on successful results supplied by the repository owner |

No additional correctness defect was identified in this internal review. This is not a formal proof, penetration test, or independent third-party cryptographic audit.

## Verification required before merge

- All Password Core tests pass on Linux, Windows, and macOS in the PR workflow.
- Native platform Clippy and formatting checks pass.
- Desktop build matrix succeeds for supported Linux, Windows, and macOS targets.
- The repository owner confirms the PR workflow result; this review does not inspect or monitor CI runs.

## Remaining security gate

Do not enable real credential storage or describe NQPW v1 as independently audited until Windows ACL behavior has been verified for the actual application data directory, Windows durability expectations are explicitly accepted, and an independent security reviewer has examined the implementation and threat model.
