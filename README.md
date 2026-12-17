<p align="center">
  <img src="assets/branding/nexus-q-password-wordmark.png" alt="NEXUS-Q Password" width="560">
</p>

<p align="center">
  <a href="https://github.com/lecodev-26/nexus-q-password/actions/workflows/build.yml"><img alt="CI" src="https://github.com/lecodev-26/nexus-q-password/actions/workflows/build.yml/badge.svg"></a>
  <img alt="Version" src="https://img.shields.io/badge/version-0.1.0-111111">
  <img alt="Backend" src="https://img.shields.io/badge/backend-Rust-000000?logo=rust">
  <img alt="Desktop" src="https://img.shields.io/badge/desktop-Tauri%202-000000?logo=tauri">
  <img alt="Frontend" src="https://img.shields.io/badge/frontend-Svelte%205-000000?logo=svelte">
  <img alt="Language" src="https://img.shields.io/badge/language-TypeScript-000000?logo=typescript">
</p>

<p align="center">
  <img src="assets/branding/nexus-q-password-banner.webp" alt="NEXUS-Q Password — Your credentials. Your control." width="100%">
</p>

# NEXUS-Q Password

**Your credentials. Your control.**

## Screenshots

Explore the NEXUS-Q Password desktop interface. These screenshots show the current application, including its local vault setup, password generator, encrypted backups and settings.

<p align="center">
  <img src="assets/screenshots/overview.png" alt="NEXUS-Q Password overview" width="48%">
  <img src="assets/screenshots/encrypted-vault-setup.png" alt="Create an encrypted local vault" width="48%">
</p>
<p align="center">
  <img src="assets/screenshots/password-generator.png" alt="Cryptographically secure password generator" width="48%">
  <img src="assets/screenshots/encrypted-backups.png" alt="Encrypted backup screen" width="48%">
</p>
<p align="center">
  <img src="assets/screenshots/settings.png" alt="Application settings and automatic lock preferences" width="48%">
</p>

NEXUS-Q Password is an independent, local-first desktop password manager designed to generate strong passwords and manage credentials in a locally encrypted vault. It is built with **Rust, Tauri 2, Svelte 5, TypeScript and Vite**.

> **Release status:** NEXUS-Q Password `0.1.0` is ready for personal use as a local-first desktop password manager. Its vault is encrypted on disk and stays on this device. Keep your master password safe: it cannot be recovered if lost.

## Product principles

- **Local-first:** no cloud account, hosted service or network connection is required for core password management.
- **Privacy by default:** credential content, master passwords and key material must never enter logs, telemetry, crash reports or issue attachments.
- **Fail closed:** malformed, unsupported or tampered vault data must never yield partial plaintext.
- **Independent application:** Password has its own codebase, storage, lifecycle and security boundary; it does not depend on NEXUS-Q Sign or NEXUS-Q Vault.
- **Consistent ecosystem experience:** the interface follows the shared NEXUS-Q desktop design language.

## Planned 0.1.0 scope

- Master-password protected local vault with create, unlock, lock and password change.
- Credential creation, editing, deletion, search, categories, tags and favorites.
- Cryptographically secure password generator and local password-reuse indicators.
- Automatic locking and clipboard clearing with platform-aware safeguards.
- Independently encrypted backups and documented import/export.
- A separately specified NEXUS-Q identity protection/transfer capability, gated on protocol design and security review.
- Native Linux, Windows and macOS desktop packages.

These are release goals, not claims that all features are implemented. See [PRODUCT.md](docs/PRODUCT.md).

## Technology

| Layer | Technology |
| --- | --- |
| Desktop shell | Tauri 2 |
| Frontend | Svelte 5 + TypeScript |
| Frontend tooling | Vite |
| Native backend | Rust |
| Password generation | OS CSPRNG with unbiased selection |
| Vault key derivation | Argon2id |
| Vault authenticated encryption | XChaCha20-Poly1305 |

The vault uses Argon2id key derivation and XChaCha20-Poly1305 authenticated encryption with bounded format parameters, protected local storage, and a versioned credential document. The maintainers completed an internal implementation and security review; this is not a third-party certification. See the [security architecture](docs/architecture/SECURITY_ARCHITECTURE.md), [vault format](docs/architecture/VAULT_FORMAT_V1.md), [security review](docs/architecture/NQPW_V1_SECURITY_REVIEW.md) and [threat model](docs/security/THREAT_MODEL.md).

## Architecture

```text
NEXUS-Q Password
├── apps/desktop
│   ├── src/                 Svelte + TypeScript interface
│   ├── public/              Static frontend assets
│   ├── icons/               Native application icons
│   └── src/                 Rust/Tauri application entry points
├── crates/password-core    Password generation and vault cryptography
├── assets/branding          Logo, banner and original brand assets
├── docs/                    Product, architecture and security documents
└── .github/workflows        Manual validation and artifact generation
```

The desktop application is independent of Sign and Vault. It does not share their databases, sessions, identities, keys or runtime services.

## Build from source

### Prerequisites

- Node.js and npm.
- Rust stable toolchain.
- Tauri 2 system dependencies for your operating system.
- The platform SDK and compiler required by Tauri.

Follow the official [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your platform.

### Install frontend dependencies

```bash
cd apps/desktop
npm ci
```

### Run in development

```bash
cd apps/desktop
npx tauri dev
```

### Build a desktop bundle

```bash
cd apps/desktop
npx tauri build
```

### Run checks

```bash
cd apps/desktop
npm run check
npm run build

cd ../..
cargo fmt --manifest-path apps/desktop/Cargo.toml -- --check
cargo test --locked --manifest-path crates/password-core/Cargo.toml
```

## Continuous integration

GitHub Actions is manually triggered with `workflow_dispatch`. It validates the project and generates temporary native build artifacts for supported platforms. Artifacts are retained for a limited period.

The workflow builds and validates the application on supported CI platforms. Release packages are distributed separately; verify the checksum and package requirements before installation. The internal security review and the available automated and local smoke tests are documented in the repository.

## Security reporting

See [SECURITY.md](SECURITY.md). Do not submit real passwords, vault files, private keys or recovery material in issues or reports. Please report suspected vulnerabilities privately to the maintainers.

## License

The project is currently published without a declared open-source license. All rights are reserved unless a license is added to this repository.
