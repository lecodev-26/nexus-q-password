# NQPW v1 — optional external security review brief

**Target:** NEXUS-Q Password `0.1.0`, NQPW encrypted-container v1  
**Review status:** requested / not yet performed  
**Review baseline:** PR #11, branch `security/issue-1-nqpw-v1-hardening`, commit `340b7885ba2425f4cf06b70fa8df31f8e2506eda`  
**Base commit:** `713254e72c3fc0cce524841a68cc020b01d6fca8`

This brief is an optional second-opinion handoff for a future external reviewer. The project maintainers have completed and documented their internal implementation and security review in `NQPW_V1_SECURITY_REVIEW.md`. An external review is not a launch prerequisite and must not be implied to have occurred.

## Review objective

If an external second opinion is commissioned later, assess whether the NQPW v1 encrypted-container implementation and its local persistence boundary are fit to protect credential data, identify exploitable defects or unsafe assumptions, and specify any remediation.

The reviewer should inspect the source at the exact baseline above rather than relying on this brief or the internal review as proof of correctness.

## In-scope implementation

- `crates/password-core/src/lib.rs` — NQPW v1 encoding, parsing, Argon2id derivation, XChaCha20-Poly1305 authentication, error behavior, and zeroization.
- `crates/password-core/src/vault_storage.rs` — bounded reads, symlink/reparse handling, exclusive staging, no-replace creation, atomic replacement, durability signaling, and cleanup.
- `apps/desktop/src/windows_acl.rs` — Windows application-data directory and vault-file DACL creation, hardening, verification, and native integration tests.
- `apps/desktop/src/main.rs` — the desktop boundary that resolves the vault path and calls the core storage/crypto APIs. Review only the assumptions relevant to the container and persistence boundary; later credential-record functionality is not part of this issue.
- `docs/architecture/VAULT_FORMAT_V1.md` — normative v1 format specification.
- `docs/security/THREAT_MODEL.md` — product threat model and stated trust boundaries.
- `docs/security/DEPENDENCY_REVIEW.md` — dependency rationale and limitations.

## Questions the review should answer

### Format and cryptography

1. Is the 66-byte canonical header unambiguous, fully validated, and correctly authenticated as AEAD associated data?
2. Are Argon2id v1.3 parameters validated before expensive work, with adequate lower/upper bounds and no integer/length edge cases?
3. Are password bytes, salt, nonce, key derivation, encryption/decryption, and error distinctions handled safely?
4. Are random salt and nonce generation, nonce lifecycle, key handling, and zeroization adequate for the stated threat model?
5. Can malformed, oversized, truncated, extended, downgraded, or tampered envelopes trigger resource exhaustion, panic, partial plaintext, or an authentication bypass?

### Filesystem and persistence

1. Can an attacker exploit symlinks, Windows reparse points, path races, pre-existing files, or concurrent operations to redirect, disclose, corrupt, or replace a vault?
2. Are initial creation and replacement truly atomic under the stated platform assumptions, and are no-replace semantics preserved?
3. Are temporary files exclusive, unpredictable, appropriately permissioned, ciphertext-only, and cleaned up on ordinary failures?
4. Are uncertain commit outcomes reported accurately so callers cannot blindly retry and overwrite data?
5. Are Unix directory synchronization and Windows `MOVEFILE_WRITE_THROUGH` claims technically accurate and appropriately qualified?

### Windows access control

1. Does the protected DACL grant only the intended principals and rights, with correct inheritance on new and replaced vault files?
2. Are SID acquisition, security-descriptor ownership, Win32 API calls, and error paths memory-safe and correct?
3. Are reparse-point checks and DACL verification sufficient for the actual app-data path, including realistic race conditions?
4. Does the policy make clear that other processes running as the same user, SYSTEM, and local Administrators remain within the trusted boundary?

### Integration and test coverage

1. Are core/storage APIs composed safely by the desktop integration, and are their assumptions documented?
2. Do tests meaningfully cover wrong passwords, header/ciphertext tampering, KDF bounds, malformed/truncated/oversized inputs, atomic create/replace, concurrency, and native Windows ACL behavior?
3. What additional fuzzing, fault injection, platform tests, or design changes are required before real credentials are enabled?

## Known limitations to evaluate, not silently waive

- The internal review is not an independent audit, penetration test, or formal proof.
- Native CI has passed on Linux, Windows, and macOS. Run #9 for the stated baseline completed 8/8 jobs; the Windows job ran the ACL/storage integration tests and built the native installer.
- The development host has no Windows desktop session. The Windows runner exercises native filesystem APIs and builds the installer, but it does not launch an installed Tauri GUI or perform destructive power-loss testing.
- `MOVEFILE_WRITE_THROUGH` is an operating-system durability request, not an absolute guarantee against hardware, controller-cache, or filesystem failure.
- Logical vault-document/schema validation belongs to the consuming layer and must be completed before credential records are enabled. Empty plaintext is valid at the envelope layer, not a valid usable vault document.
- Malware or another process already executing as the same user, a privileged administrator, a compromised OS/kernel, and hardware compromise are not prevented by this container layer; assess whether those exclusions are appropriate and clearly communicated.

## Required reviewer deliverable

Please provide a written report containing:

- Reviewer identity/qualification and review date.
- Exact commit reviewed and whether the working tree/source matched it.
- Scope and methods (manual source review, tests, fuzzing, static analysis, platform inspection, etc.).
- Findings with severity (`Critical`, `High`, `Medium`, `Low`, or `Informational`), affected file/line, preconditions, impact, reproducibility, and remediation.
- Explicit statement of areas not reviewed or not independently verified.
- A final disposition: `Approved`, `Approved with conditions`, or `Not approved` for enabling real credential storage.

Any future external review should resolve or explicitly disposition all Critical and High findings, and document Medium findings for project-owner decision. Neither internal nor external review should be represented as a certification or guarantee of absolute security.

## Evidence available

- Internal review: `docs/architecture/NQPW_V1_SECURITY_REVIEW.md`.
- Format specification: `docs/architecture/VAULT_FORMAT_V1.md`.
- Threat model: `docs/security/THREAT_MODEL.md`.
- Native CI evidence: <https://github.com/lecodev-26/nexus-q-password/actions/runs/48902884905>.
- Implementation PR: <https://github.com/lecodev-26/nexus-q-password/pull/11>.

Do not include real credentials, master passwords, decrypted vault data, private keys, or other secrets in the review report or issue tracker.
