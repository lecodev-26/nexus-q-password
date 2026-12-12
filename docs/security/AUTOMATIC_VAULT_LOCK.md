# Automatic vault locking

NEXUS-Q Password locks the in-memory vault session after a configurable period
without user activity. The supported intervals are 1, 5, 10, 15, and 30 minutes;
the default is 5 minutes. The preference is local to this application profile.

## Enforcement

- The Rust backend owns the inactivity deadline. Frontend activity events only
  refresh the backend timestamp; they are not the security boundary.
- Sensitive credential commands check the deadline while holding the vault
  runtime mutex before accessing the session. A stale UI cannot extend an
  expired session or continue using it.
- A backend timer checks the deadline once per second and emits `vault-locked`
  after automatic locking. The frontend responds by clearing displayed
  credential records, reveal state, and password form values.
- If the application window loses foreground focus, an active session is locked.
  This conservative policy also covers OS session-lock screens on desktop
  environments that report the normal window-focus transition. It can also
  lock when the user switches to another application.
- On resume, the backend compares elapsed wall time with elapsed monotonic time.
  A wall-time gap greater than two seconds is treated as a possible system
  suspend and locks the active session. A forward system-clock adjustment can
  therefore cause a safe, early lock; a backward adjustment does not extend an
  already-expired monotonic inactivity deadline.
- If an active session has no activity timestamp, it is locked rather than
  treated as indefinitely fresh.

## Key and memory handling

Locking takes ownership of the active `VaultSession`, calls its `lock()` method,
and drops it. The session's protected key material is zeroized by the session
implementation. The backend clears its activity timestamp and notifies the UI.
Frontend cleanup is best-effort and cannot guarantee erasure of copies already
made by the WebView, operating system, swap, or crash dumps.

## Verification

Deterministic Rust tests cover supported timeout values, the inactivity boundary,
missing activity timestamps, focus-loss locking behavior, and simulated
suspend/resume using injected monotonic and wall-clock timestamps. The actual
window-focus event is wired through Tauri's window event handler; platform CI
builds validate the native integration on supported desktop targets.
