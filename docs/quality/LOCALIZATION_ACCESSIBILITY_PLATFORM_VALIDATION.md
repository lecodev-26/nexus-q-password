# Localization, accessibility, and platform validation

## Scope

This record tracks the NEXUS-Q Password 0.1.0 desktop UI requirements for English, Spanish, and Catalan; keyboard and assistive-technology support; theme consistency; and Linux, Windows, and macOS packaging.

## Localization

- English (`en`), Spanish (`es`), and Catalan (`ca`) are the supported UI locales.
- The UI validation suite checks locale-manifest coverage, dictionary key parity, non-empty translations, placeholder parity, and every literal translation key referenced by the Svelte UI.
- Locale changes update the document `lang` attribute and persist locally; invalid saved locale values fall back to English.

## Accessibility requirements and checks

- Native buttons, links, inputs, selects, textareas, labels, and fieldsets are used for keyboard-operable controls.
- A translated skip link moves keyboard users to the focusable main landmark. The brand link also targets that valid landmark.
- Navigation exposes labels and current-page state; decorative brand/navigation/feature icons are hidden from assistive technology.
- Credential reveal controls expose their target, expanded state, and credential-specific accessible names; external credential links announce that they open a new tab.
- Dynamic vault status and feedback messages use polite live regions; the active page heading is announced after navigation.
- Focus-visible outlines are present for links and form controls; reduced-motion preferences are respected.
- Automated contrast checks cover primary text, muted text, and focus indicators against light and dark theme surfaces.
- `svelte-check` must report zero errors and warnings. The UI contract tests run in CI.

These automated checks do not replace manual keyboard-only testing or testing with platform screen readers (VoiceOver, NVDA, and Orca). Those checks have not yet been completed and must be recorded separately before claiming a complete accessibility review.

## Platform validation matrix

| Platform | CI build artifact | Native core tests | Manual installer install/launch |
|---|---|---|---|
| Linux x86_64 | `.deb` and AppImage | Yes | `.deb` built locally; metadata and contents inspected; the extracted packaged binary remained running for 8 seconds with no fatal startup output (only an informational WebKit font-catalogue message). SHA-256: `5718e072283b530f872f7ab4fec7deb295e19339ffe24407656b4da961d0723e`. Package-manager installation and interactive UI review remain pending. |
| Windows x86_64 | MSI and NSIS installer | Yes, including Windows storage/ACL integration tests | Pending a Windows desktop session. |
| macOS Apple Silicon | DMG | Yes, on macOS runner | Pending an Apple Silicon macOS desktop session. |
| macOS Intel | DMG | macOS runner build | Pending an Intel macOS desktop session or equivalent supported hardware. |

The cross-platform CI workflow additionally inspects Linux `.deb` metadata and extracts the AppImage filesystem, checks Windows MSI/NSIS artifact presence and size, and mounts each macOS DMG to inspect its app bundle identifier. These package-structure checks, CI artifact generation, and native unit/integration tests are not evidence that an installer has been manually installed and launched. No manual Windows or macOS installer smoke test is claimed by this record. Document any platform-specific limitations only after observing them on that platform.

## Completion evidence

For each manual smoke test, record OS version, architecture, artifact name and checksum, install result, first launch result, window rendering, keyboard navigation, locale switching, light/dark theme, vault create/unlock/lock, clean exit, and any OS permission prompts. Do not use real credentials during validation.

The issue is not complete until the automated checks, accessibility review, and required manual installer smoke tests have evidence recorded for all supported targets.
