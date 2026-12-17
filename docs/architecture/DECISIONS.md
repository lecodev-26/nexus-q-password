# Architecture decision record

## ADR-001 — Independent local-first desktop application

**Status:** accepted.

NEXUS-Q Password is a standalone product. It uses Tauri 2, Svelte 5, TypeScript, and Rust, but owns its own vault format, application services, repository, build, and release lifecycle. It has no runtime or build dependency on Sign, Vault, or the separate NEXUS-Q Core repository.

**Reason:** independent installation and release cadence, reduced coupling, and a clear security boundary for password data.

## ADR-002 — Reproduce the NEXUS-Q family visual system

**Status:** accepted.

The application will reproduce the actual Sign/Vault design: Inter/system typography, monochrome light/dark palettes, black sidebar, restrained grey surfaces and borders, compact rounded controls, and the same desktop shell proportions. Product-specific screens may differ, but shared visual tokens and layout patterns must remain consistent.

**Reason:** visual consistency across the NEXUS-Q desktop ecosystem.

## ADR-003 — Password-based authenticated encryption

**Status:** proposed for implementation and review.

Use Argon2id to derive a 256-bit key from the master password and a unique random salt, then XChaCha20-Poly1305 to encrypt the complete vault payload. Use fresh OS-random nonces, authenticate the canonical public header as associated data, and do not store a password verifier or derived key.

**Reason:** a memory-hard password KDF plus authenticated encryption provides a well-understood construction without designing custom cryptography. Exact crate versions, parameters, encoding, and tests remain release gates.

## ADR-004 — Manual CI builds only

**Status:** accepted.

CI is manually triggered (`workflow_dispatch`), validates the frontend and Rust code, and uploads temporary build artifacts. It does not publish releases, deploy services, or attach binaries to GitHub Releases. Repository visibility is public; release publication remains a separate, explicitly approved action.

**Reason:** match the established Sign workflow and retain release control.

## ADR-005 — Defer NEXUS-Q identity transfer protocol

**Status:** accepted as a gate.

The identity protection/transfer capability is part of the planned product scope, but no cryptographic protocol will be implemented until its object model, algorithms, recipient authentication, key lifecycle, recovery, format, and interoperability are separately specified and reviewed.

**Reason:** identity transfer is a distinct security protocol and must not be improvised or conflated with vault encryption.


## ADR-006 — Freeze NQPW encrypted container v1 encoding

**Status:** accepted as the v1 implementation profile; pending independent security review.

The NQPW v1 header is exactly 66 bytes with big-endian integer fields, fixed algorithm identifiers, Argon2id v1.3, XChaCha20-Poly1305, a 16-byte salt, a 24-byte nonce, a 32-byte derived key, and a 64 MiB total-container limit. The complete header is authenticated as AEAD associated data. Unknown versions, algorithms, reserved values, unsafe KDF parameters, inconsistent lengths, truncation, and trailing bytes fail closed.

Atomic persistence is a separate platform-sensitive layer and must not be implemented using a delete-then-rename fallback. Real credential storage remains gated on complete schema validation, safe atomic replacement on all supported platforms, session lifecycle, and security review.

**Reason:** remove ambiguity from the binary format and make parser behavior testable without weakening the platform-specific durability requirements.


## ADR-007: Use a cross-platform atomic writer for vault persistence

**Status:** Accepted for the v1 persistence implementation; platform-specific release verification remains required.

**Decision:** Use `atomic-write-file` for Unix/macOS staged encrypted-envelope replacement and directory sync. On Windows, use an NQPW-owned same-directory staging path, sync the staged file, and publish with `MoveFileExW`; replacement requests `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`, while initial creation requests `MOVEFILE_WRITE_THROUGH` without replacement. Unix staged files are mode `0600`; Windows staging files inherit the protected application-data directory DACL. All reads and writes enforce the NQPW 64 MiB envelope limit.

**Rationale:** The generic Windows path in `atomic-write-file 0.3.1` uses `std::fs::rename` and does not request write-through. The NQPW-specific Windows path therefore uses the native API directly so the OS is asked not to return until the move is flushed to disk. The staged file is created in the destination directory to keep the operation on-volume. This is a stronger durability request, not an absolute guarantee against faulty storage hardware, controller caches, or filesystem defects. The app must use a private application-owned directory; atomic replacement is not a defense against a hostile writer controlling that directory.

**Consequences:** The storage layer accepts ciphertext envelopes only. The caller remains responsible for serializing and validating the logical vault schema and for authenticating/decrypting via the crypto core. On Windows, the desktop integration applies and verifies a protected DACL containing only the current user, Local System, and local Administrators; existing vault-file ACLs are reset and checked, while new staging files inherit the directory policy. Native Windows tests exercise replacement and initial creation; the desktop Windows runtime integration test verifies the protected directory DACL, inherited ACLs on created and replaced vault files, successful reload after replacement, staging-file cleanup, and fail-closed handling of invalid directory/vault object types. Linux desktop smoke testing has been completed. Installed-app GUI smoke testing on Windows and macOS and destructive power-loss testing are not claimed as completed; the internal security review is documented and no third-party certification is claimed. A Unix directory-sync failure after publication is reported distinctly; Windows MoveFileExW errors are treated as outcome-uncertain so callers do not blindly retry.

## ADR-008 — Proposed NEXUS-Q identity protection and transfer protocol

**Status:** Scope and key design constraints confirmed by the product owner on 16 December 2026; complete protocol approval and independent cryptographic review remain pending. Not approved for implementation.

**Owner-confirmed constraints:** NQIT migrates only the owner’s own identity between devices they control; the v1 ML-KEM-768/ML-DSA-65 suite is mandatory with no classical fallback or downgrade; NQIK/NQIR use fixed Argon2id v1.3 parameters (`m=65536` KiB, `t=3`, `p=1`, 32-byte output) without automatic weakening; and identity rotation, generation, recovery, and revocation follow the rules in the protocol document.

**Proposal:** Define separate NQID public identity manifests, NQIT one-time encrypted migration envelopes, and NQIR offline recovery archives. The proposed fixed v1 suite is ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204), HKDF-SHA-256 (RFC 5869), AES-256-GCM (RFC 5116), JCS canonical JSON (RFC 8785), and SHA-256. Transfers migrate one owner's identity to a destination device using a one-time destination key and full out-of-band fingerprint verification. Identity-unlock and recovery secrets are independent of all NQPW/NQBK secrets.

**Rationale:** Keep identity keys and protocol lifecycle separate from password-vault encryption, use named standardized primitives, make destination/source trust explicit, and prevent silent algorithm fallback or replay where local state remains intact.

**Consequences and gates:** NQIT is an application-level composition, not RFC 9180 HPKE. The complete proposal in [`docs/security/IDENTITY_PROTECTION_AND_TRANSFER.md`](../security/IDENTITY_PROTECTION_AND_TRANSFER.md) requires owner approval and independent cryptographic review before implementation. NIST FIPS 203/204 errata must be checked. If the exact suite or a maintained implementation is unsuitable, revise the proposal through a new review; do not silently downgrade. Interoperability vectors and cross-platform/independent implementation tests are mandatory before release.
