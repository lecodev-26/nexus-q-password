# Password generation and clipboard handling

**Status:** implementation baseline for issue #4. This document describes the local generator and best-effort clipboard lifecycle; it is not an independent security audit.

## Password generation

- Passwords are generated in Rust with the operating-system CSPRNG (`getrandom`). The frontend never uses `Math.random` for secret generation.
- Length is bounded to 8–128 ASCII characters.
- The user can select lowercase, uppercase, digits, and symbols. At least one character from every selected class is inserted before the final Fisher–Yates shuffle.
- Character selection and shuffle indices use rejection sampling over 32-bit random values. Values in the incomplete modulo tail are discarded rather than reduced modulo the alphabet size, avoiding modulo bias.
- The optional ambiguous-character policy excludes `I`, `l`, `1`, `O`, and `0` from every selected class. The backend applies this policy; it is not only a presentation filter.
- The strength label is an approximate search-space estimate based on requested length and selected alphabet size. It is guidance, not a password audit, crack-time prediction, or guarantee; actual security also depends on the random source, storage, reuse, and threat model.
- The generated Rust string is held in a `Zeroizing<String>` until it crosses Tauri IPC for the requested UI operation. Frontend display state is cleared when leaving the generator screen. JavaScript/WebView memory zeroization cannot be guaranteed.

## Clipboard lifecycle

- Copy uses the WebView's platform clipboard API (`navigator.clipboard`), which delegates to the active desktop/WebView implementation on Windows, macOS, and Linux.
- After copying, the app schedules a 30-second best-effort expiry. Before clearing, it reads the current plain-text clipboard and compares it with the exact generated password. It writes an empty string only if the clipboard still matches that value.
- Leaving the generator screen clears the displayed password and immediately attempts the same compare-before-clear operation. App shutdown also makes a best-effort attempt.
- If another application or the user has replaced the clipboard content before the comparison, the comparison fails and NEXUS-Q leaves the newer content untouched.
- The Web Clipboard API does not provide an atomic compare-and-set operation. A small race remains if another process changes the clipboard between the read and the subsequent empty write; the app minimizes this window but cannot eliminate it portably.
- If clipboard read permission or platform support is unavailable, the app does not blindly overwrite the clipboard. It reports that manual clearing is required.

## Platform and operational limitations

Clipboard behavior is controlled by the operating system, desktop session, WebView, permissions, clipboard managers, and remote-desktop integrations. The compare-before-clear behavior is best-effort rather than an atomic ownership guarantee. Linux X11 and Wayland sessions can differ; macOS and Windows may expose different WebView permission behavior. The application cannot guarantee that clipboard history, clipboard-manager synchronization, remote clipboard forwarding, or copies already consumed by another process are erased.

The 30-second timer runs while the application process and WebView remain active. If the process is forcibly terminated, the device loses power, or the WebView is suspended before the timer runs, expiry may not execute. The app therefore never claims secure or guaranteed clipboard erasure. Users should avoid copying passwords on shared devices and should clear clipboard history through their operating system when appropriate.
