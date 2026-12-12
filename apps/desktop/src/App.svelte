<script lang="ts">
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { listen } from "@tauri-apps/api/event";

  type Page = "overview" | "passwords" | "generator" | "backups" | "settings";
  type CredentialRecord = {
    id: string; title: string; username: string; password: string; url: string;
    notes: string; category: string; tags: string[]; favorite: boolean;
    created_at: number; updated_at: number;
  };
  let page: Page = "overview";
  let dark = false;
  let generatorLength = 24;
  let includeLowercase = true;
  let includeUppercase = true;
  let includeDigits = true;
  let includeSymbols = true;
  let generatedPassword = "";
  let generatorMessage = "";
  let generatorBusy = false;
  let vaultExists = false;
  let vaultUnlocked = false;
  let vaultLoading = true;
  let vaultBusy = false;
  let vaultMessage = "";
  let vaultMessageError = false;
  let masterPassword = "";
  let confirmMasterPassword = "";
  let newMasterPassword = "";
  let confirmNewMasterPassword = "";
  let autoLockMinutes = 5;
  let autoLockMessage = "";
  let lastActivityPing = 0;
  let credentials: CredentialRecord[] = [];
  let credentialSearch = "";
  let credentialBusy = false;
  let credentialMessage = "";
  let credentialMessageError = false;
  let editingCredentialId = "";
  let credentialTitle = "";
  let credentialUsername = "";
  let credentialPassword = "";
  let credentialUrl = "";
  let credentialNotes = "";
  let credentialCategory = "";
  let credentialTags = "";
  let credentialFavorite = false;
  let revealedCredentialIds: string[] = [];

  const navigation: { id: Page; icon: string; label: string }[] = [
    { id: "overview", icon: "◫", label: "Overview" },
    { id: "passwords", icon: "▤", label: "Passwords" },
    { id: "generator", icon: "✳", label: "Generator" },
    { id: "backups", icon: "◷", label: "Backups" },
  ];

  $: hasCharacterClass = includeLowercase || includeUppercase || includeDigits || includeSymbols;

  function applyTheme(value: boolean): void {
    dark = value;
    document.body.classList.toggle("dark", value);
    document.documentElement.style.colorScheme = value ? "dark" : "light";
    localStorage.setItem("nexus-q-password-theme", value ? "dark" : "light");
  }

  function navigate(next: Page): void {
    if (next !== "generator") {
      generatedPassword = "";
      generatorMessage = "";
    }
    page = next;
  }

  async function generatePassword(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    generatorBusy = true;
    generatorMessage = "";
    generatedPassword = "";
    try {
      generatedPassword = await invoke<string>("generate_password", {
        length: Number(generatorLength),
        lowercase: includeLowercase,
        uppercase: includeUppercase,
        digits: includeDigits,
        symbols: includeSymbols,
      });
    } catch {
      generatorMessage = "The password could not be generated. Check the selected options and try again.";
    } finally {
      generatorBusy = false;
    }
  }

  async function refreshVaultStatus(): Promise<void> {
    vaultLoading = true;
    try {
      vaultExists = await invoke<boolean>("vault_exists");
      vaultUnlocked = await invoke<boolean>("vault_is_unlocked");
      if (!vaultUnlocked) clearCredentialState();
    } catch {
      vaultMessage = "The vault status could not be read. Restart the application and try again.";
      vaultMessageError = true;
    } finally {
      vaultLoading = false;
    }
  }

  async function updateAutomaticLock(): Promise<void> {
    try {
      await invoke("vault_set_idle_timeout", { seconds: autoLockMinutes * 60 });
      localStorage.setItem("nexus-q-password-auto-lock", String(autoLockMinutes));
      autoLockMessage = `The vault will lock after ${autoLockMinutes} minutes without activity.`;
    } catch {
      autoLockMessage = "The automatic-lock interval could not be updated.";
    }
  }

  async function createVault(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    vaultMessage = "";
    vaultMessageError = false;
    if (masterPassword.length < 12) {
      vaultMessage = "Use a master password with at least 12 characters.";
      vaultMessageError = true;
      return;
    }
    if (masterPassword !== confirmMasterPassword) {
      vaultMessage = "The master passwords do not match.";
      vaultMessageError = true;
      return;
    }
    vaultBusy = true;
    try {
      await invoke("vault_create", { masterPassword });
      masterPassword = "";
      confirmMasterPassword = "";
      await refreshVaultStatus();
      await refreshCredentials();
      vaultMessage = "Your encrypted vault has been created and is unlocked on this device.";
    } catch {
      vaultMessage = "The vault could not be created. Check available storage and try again.";
      vaultMessageError = true;
    } finally {
      masterPassword = "";
      confirmMasterPassword = "";
      vaultBusy = false;
    }
  }

  async function unlockVault(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    vaultBusy = true;
    vaultMessage = "";
    vaultMessageError = false;
    try {
      await invoke("vault_unlock", { masterPassword });
      await refreshVaultStatus();
      await refreshCredentials();
      vaultMessage = "Vault unlocked. The derived encryption key is held in protected memory for this session.";
    } catch {
      vaultMessage = "Unable to unlock the vault. Check the master password and try again.";
      vaultMessageError = true;
    } finally {
      masterPassword = "";
      vaultBusy = false;
    }
  }

  async function lockVault(): Promise<void> {
    vaultBusy = true;
    vaultMessage = "";
    vaultMessageError = false;
    try {
      await invoke("vault_lock");
      clearCredentialState();
      await refreshVaultStatus();
      vaultMessage = "Vault locked. The active encryption key and displayed credential data have been cleared.";
    } catch {
      vaultMessage = "The vault could not be locked. Please try again.";
      vaultMessageError = true;
    } finally {
      vaultBusy = false;
    }
  }

  async function changeMasterPassword(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    vaultMessage = "";
    vaultMessageError = false;
    if (newMasterPassword.length < 12) {
      vaultMessage = "Use a new master password with at least 12 characters.";
      vaultMessageError = true;
      return;
    }
    if (newMasterPassword !== confirmNewMasterPassword) {
      vaultMessage = "The new master passwords do not match.";
      vaultMessageError = true;
      return;
    }
    vaultBusy = true;
    try {
      await invoke("vault_change_master_password", { newMasterPassword });
      vaultMessage = "Master password changed successfully.";
    } catch {
      vaultMessage = "The master password change could not be confirmed. If the save result was uncertain, the vault was locked; reopen it with the old or new password.";
      vaultMessageError = true;
    } finally {
      newMasterPassword = "";
      confirmNewMasterPassword = "";
      vaultBusy = false;
    }
  }

  function clearCredentialForm(): void {
    editingCredentialId = "";
    credentialTitle = "";
    credentialUsername = "";
    credentialPassword = "";
    credentialUrl = "";
    credentialNotes = "";
    credentialCategory = "";
    credentialTags = "";
    credentialFavorite = false;
  }

  function clearCredentialState(): void {
    credentials = [];
    credentialSearch = "";
    revealedCredentialIds = [];
    clearCredentialForm();
  }

  async function refreshCredentials(): Promise<void> {
    if (!vaultUnlocked) { clearCredentialState(); return; }
    credentialBusy = true;
    try {
      credentials = await invoke<CredentialRecord[]>("vault_credentials_list", { search: credentialSearch });
    } catch {
      await refreshVaultStatus();
      credentialMessage = "Credentials could not be loaded. The vault may have locked; unlock it and try again.";
      credentialMessageError = true;
      credentials = [];
    } finally {
      credentialBusy = false;
    }
  }

  function editCredential(item: CredentialRecord): void {
    editingCredentialId = item.id;
    credentialTitle = item.title;
    credentialUsername = item.username;
    credentialPassword = item.password;
    credentialUrl = item.url;
    credentialNotes = item.notes;
    credentialCategory = item.category;
    credentialTags = item.tags.join(", ");
    credentialFavorite = item.favorite;
    credentialMessage = "";
  }

  async function saveCredential(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!vaultUnlocked || !credentialTitle.trim()) return;
    credentialBusy = true;
    credentialMessage = "";
    credentialMessageError = false;
    try {
      credentials = await invoke<CredentialRecord[]>("vault_credential_save", {
        record: {
          id: editingCredentialId,
          title: credentialTitle,
          username: credentialUsername,
          password: credentialPassword,
          url: credentialUrl,
          notes: credentialNotes,
          category: credentialCategory,
          tags: credentialTags.split(",").map((tag) => tag.trim()).filter(Boolean),
          favorite: credentialFavorite,
          created_at: 0,
          updated_at: 0,
        },
      });
      credentialSearch = "";
      clearCredentialForm();
      credentialMessage = "Credential saved in the encrypted vault.";
    } catch {
      await refreshVaultStatus();
      credentialMessage = "Credential could not be saved. If the save result was uncertain, the vault was locked; reopen it before continuing.";
      credentialMessageError = true;
    } finally {
      credentialBusy = false;
    }
  }

  async function deleteCredential(id: string): Promise<void> {
    if (!vaultUnlocked || !window.confirm("Delete this credential permanently from the vault?")) return;
    credentialBusy = true;
    credentialMessage = "";
    try {
      credentials = await invoke<CredentialRecord[]>("vault_credential_delete", { id });
      if (editingCredentialId === id) clearCredentialForm();
      revealedCredentialIds = revealedCredentialIds.filter((item) => item !== id);
      credentialMessage = "Credential deleted from the encrypted vault.";
      credentialMessageError = false;
    } catch {
      await refreshVaultStatus();
      credentialMessage = "Credential could not be deleted. Reopen the vault if the save outcome was uncertain.";
      credentialMessageError = true;
    } finally {
      credentialBusy = false;
    }
  }

  async function toggleFavorite(item: CredentialRecord): Promise<void> {
    if (credentialBusy) return;
    credentialBusy = true;
    try {
      credentials = await invoke<CredentialRecord[]>("vault_credential_save", {
        record: { ...item, favorite: !item.favorite },
      });
    } catch {
      await refreshVaultStatus();
      credentialMessage = "Favorite status could not be saved.";
      credentialMessageError = true;
    } finally {
      credentialBusy = false;
    }
  }

  function toggleCredentialReveal(id: string): void {
    revealedCredentialIds = revealedCredentialIds.includes(id)
      ? revealedCredentialIds.filter((item) => item !== id)
      : [...revealedCredentialIds, id];
  }

  async function copyGeneratedPassword(): Promise<void> {
    if (!generatedPassword) return;
    try {
      await navigator.clipboard.writeText(generatedPassword);
      generatorMessage = "Copied to clipboard. Clear it manually when you are finished.";
    } catch {
      generatorMessage = "Clipboard access is unavailable. Select and copy the password manually.";
    }
  }

  onMount(() => {
    let unlistenVaultLocked: (() => void) | undefined;
    void listen("vault-locked", () => {
      vaultUnlocked = false;
      masterPassword = "";
      confirmMasterPassword = "";
      newMasterPassword = "";
      confirmNewMasterPassword = "";
      clearCredentialState();
      vaultMessage = "Vault locked. Displayed credential data has been cleared.";
      vaultMessageError = false;
    }).then((unlisten) => { unlistenVaultLocked = unlisten; });

    applyTheme(localStorage.getItem("nexus-q-password-theme") === "dark");
    const savedInterval = Number(localStorage.getItem("nexus-q-password-auto-lock") ?? "5");
    autoLockMinutes = [1, 5, 10, 15, 30].includes(savedInterval) ? savedInterval : 5;
    void invoke("vault_set_idle_timeout", { seconds: autoLockMinutes * 60 });
    void refreshVaultStatus();

    const reportActivity = (): void => {
      const now = Date.now();
      if (now - lastActivityPing < 15000) return;
      lastActivityPing = now;
      void invoke("vault_touch").catch(() => undefined);
    };
    const activityEvents = ["pointerdown", "keydown", "touchstart", "wheel"] as const;
    activityEvents.forEach((event) => window.addEventListener(event, reportActivity, { passive: true }));
    const statusTimer = window.setInterval(async () => {
      try {
        const unlocked = await invoke<boolean>("vault_is_unlocked");
        if (vaultUnlocked !== unlocked) {
          vaultUnlocked = unlocked;
          if (!unlocked) {
            masterPassword = "";
            confirmMasterPassword = "";
            newMasterPassword = "";
            confirmNewMasterPassword = "";
            clearCredentialState();
            vaultMessage = "Vault locked automatically after inactivity.";
            vaultMessageError = false;
          }
        }
      } catch {
        // Keep the last known status; the next poll can recover transient IPC errors.
      }
    }, 2000);
    return () => {
      unlistenVaultLocked?.();
      activityEvents.forEach((event) => window.removeEventListener(event, reportActivity));
      window.clearInterval(statusTimer);
    };
  });
</script>

<svelte:head>
  <title>NEXUS-Q Password</title>
</svelte:head>

<div class="app-layout">
  <aside class="sidebar">
    <a class="side-brand" href="#overview" onclick={() => navigate("overview")}>
      <img src="/assets/nexus-q-mark.png" alt="NEXUS-Q" />
      <span><b>NEXUS-Q <strong>Password</strong></b><small>LOCAL CREDENTIAL VAULT</small></span>
    </a>

    <div class="side-label">WORKSPACE</div>
    <nav class="side-nav" aria-label="Main navigation">
      {#each navigation as item}
        <button class:active={page === item.id} class="nav-item" onclick={() => navigate(item.id)} aria-current={page === item.id ? "page" : undefined}>
          <span class="nav-icon">{item.icon}</span><span class="nav-label">{item.label}</span>
        </button>
      {/each}
    </nav>

    <div class="sidebar-spacer"></div>
    <nav class="side-nav settings-nav" aria-label="Settings">
      <button class:active={page === "settings"} class="nav-item" onclick={() => navigate("settings")}>
        <span class="nav-icon">⚙</span><span class="nav-label">Settings</span>
      </button>
    </nav>
    <div class="vault-status" class:unlocked={vaultUnlocked}>
      <i></i><span><b>{vaultUnlocked ? "Vault unlocked" : vaultExists ? "Vault locked" : "Vault not created"}</b><small>Local storage · {vaultUnlocked ? "session active" : "locked"}</small></span>
    </div>
    <div class="version">VERSION 0.1.0 · DEVELOPMENT</div>
  </aside>

  <main class="main-area">
    <header class="topbar">
      <div>
        <p class="eyebrow">NEXUS-Q / PASSWORD</p>
        <h1>{navigation.find((item) => item.id === page)?.label ?? "Settings"}</h1>
      </div>
      <div class="top-actions">
        <span class="status-pill">LOCAL-FIRST · OFFLINE</span>
        <button class="icon-button" onclick={() => applyTheme(!dark)} aria-label={dark ? "Switch to light theme" : "Switch to dark theme"}>{dark ? "☼" : "◐"}</button>
      </div>
    </header>

    {#if page === "overview"}
      <section class="content">
        <div class="hero-card overview-hero">
          <p class="eyebrow">PRIVATE BY DESIGN</p>
          <h2>Your credentials.<br /><span>Under your control.</span></h2>
          <p class="muted">A local password vault designed around privacy, authenticated encryption, and control that stays on your device.</p>
          <div class="meta-row"><span><b>01</b> Local encrypted vault</span><span><b>02</b> Master-password protection</span><span><b>03</b> No cloud account</span></div>
        </div>
        <div class="action-grid">
          <button class="action-card" onclick={() => navigate("passwords")}>
            <span class="feature-icon">▤</span><h3>Credential vault</h3><p>Store, organize, search, and manage your credentials in an encrypted local vault.</p>
          </button>
          <button class="action-card" onclick={() => navigate("generator")}>
            <span class="feature-icon">✳</span><h3>Password generator</h3><p>Create strong, cryptographically random passwords with configurable rules.</p>
          </button>
        </div>
        <div class="notice"><b>Development build</b><p>The security architecture and application shell are being established. Do not store real credentials in this development version.</p></div>
      </section>
    {:else if page === "passwords"}
      <section class="content">
        <div class="hero-card"><p class="eyebrow">YOUR LOCAL VAULT</p><h2>Credential vault</h2><p class="muted">Credentials, categories, tags and favorites are serialized as one versioned document and stored only inside the authenticated encrypted vault.</p></div>
        {#if vaultLoading}
          <div class="empty-state"><h3>Checking vault status…</h3><p class="muted">Reading the local vault state securely.</p></div>
        {:else if !vaultUnlocked}
          {#if vaultExists}
            <div class="vault-panel">
              <div class="vault-panel-heading"><span class="feature-icon">▣</span><div><h3>Unlock your vault</h3><p class="muted">Enter your master password to access encrypted credentials.</p></div></div>
              <form class="vault-form" onsubmit={unlockVault}>
                <label for="master-password">Master password</label><input id="master-password" type="password" bind:value={masterPassword} maxlength="1024" autocomplete="current-password" required />
                <button class="primary-action" type="submit" disabled={vaultBusy || !masterPassword}>{vaultBusy ? "Unlocking…" : "Unlock vault"}</button>
              </form>
            </div>
          {:else}
            <div class="vault-panel">
              <div class="vault-panel-heading"><span class="feature-icon">＋</span><div><h3>Create your encrypted vault</h3><p class="muted">Choose a strong master password. It cannot be recovered if you forget it.</p></div></div>
              <form class="vault-form" onsubmit={createVault}>
                <label for="create-master-password">Master password</label><input id="create-master-password" type="password" bind:value={masterPassword} minlength="12" maxlength="1024" autocomplete="new-password" required />
                <label for="confirm-master-password">Confirm master password</label><input id="confirm-master-password" type="password" bind:value={confirmMasterPassword} minlength="12" maxlength="1024" autocomplete="new-password" required />
                <p class="form-hint">Use at least 12 characters. A longer unique passphrase is recommended.</p>
                <button class="primary-action" type="submit" disabled={vaultBusy || !masterPassword || !confirmMasterPassword}>{vaultBusy ? "Creating vault…" : "Create encrypted vault"}</button>
              </form>
            </div>
          {/if}
        {:else}
          <div class="credential-toolbar">
            <form class="credential-search" onsubmit={(event) => { event.preventDefault(); void refreshCredentials(); }}>
              <label class="sr-only" for="credential-search">Search credentials</label>
              <input id="credential-search" type="search" bind:value={credentialSearch} placeholder="Search title, username, URL, notes, category or tag" />
              <button class="secondary-action" type="submit" disabled={credentialBusy}>Search</button>
            </form>
            <button class="secondary-action" type="button" onclick={() => { clearCredentialForm(); credentialMessage = ""; }}>New credential</button>
            <button class="secondary-action danger-action" type="button" onclick={lockVault} disabled={vaultBusy}>Lock vault</button>
          </div>
          <div class="credential-layout">
            <div class="credential-list-panel">
              <div class="section-heading"><div><h3>Saved credentials</h3><p class="muted">{credentials.length} shown · encrypted at rest</p></div></div>
              {#if credentialBusy}
                <div class="empty-state"><p class="muted">Working with encrypted vault…</p></div>
              {:else if credentials.length === 0}
                <div class="empty-state"><h3>No credentials found</h3><p class="muted">Create your first credential or adjust the search.</p></div>
              {:else}
                <div class="credential-list">
                  {#each credentials as item (item.id)}
                    <article class="credential-card">
                      <div class="credential-card-top"><div><h4>{item.title}</h4><p>{item.username || "No username"}</p></div><button class="favorite-button" type="button" aria-label={item.favorite ? "Remove favorite" : "Add favorite"} aria-pressed={item.favorite} onclick={() => void toggleFavorite(item)} disabled={credentialBusy}>{item.favorite ? "★" : "☆"}</button></div>
                      <div class="credential-meta">{#if item.category}<span>{item.category}</span>{/if}{#each item.tags as tag}<span>#{tag}</span>{/each}</div>
                      <div class="credential-secret"><code>{revealedCredentialIds.includes(item.id) ? item.password : "••••••••••••"}</code><button class="secondary-action" type="button" onclick={() => toggleCredentialReveal(item.id)}>{revealedCredentialIds.includes(item.id) ? "Hide" : "Reveal"}</button></div>
                      {#if item.url}<a class="credential-url" href={item.url} target="_blank" rel="noreferrer">{item.url}</a>{/if}
                      <div class="credential-actions"><button class="secondary-action" type="button" onclick={() => editCredential(item)} disabled={credentialBusy}>Edit</button><button class="secondary-action danger-action" type="button" onclick={() => void deleteCredential(item.id)} disabled={credentialBusy}>Delete</button></div>
                    </article>
                  {/each}
                </div>
              {/if}
            </div>
            <div class="credential-editor">
              <p class="eyebrow">{editingCredentialId ? "EDIT ENTRY" : "NEW ENTRY"}</p><h3>{editingCredentialId ? "Edit credential" : "Add credential"}</h3>
              <form class="credential-form" onsubmit={saveCredential}>
                <label for="credential-title">Title *</label><input id="credential-title" bind:value={credentialTitle} maxlength="120" required />
                <label for="credential-username">Username / email</label><input id="credential-username" bind:value={credentialUsername} maxlength="512" autocomplete="off" />
                <label for="credential-password">Password</label><input id="credential-password" type="password" bind:value={credentialPassword} maxlength="4096" autocomplete="new-password" />
                <label for="credential-url">Website URL</label><input id="credential-url" type="url" bind:value={credentialUrl} maxlength="2048" placeholder="https://" />
                <label for="credential-category">Category</label><input id="credential-category" bind:value={credentialCategory} maxlength="64" placeholder="Personal, Work, Finance…" />
                <label for="credential-tags">Tags</label><input id="credential-tags" bind:value={credentialTags} placeholder="Comma-separated tags" />
                <label for="credential-notes">Notes</label><textarea id="credential-notes" bind:value={credentialNotes} maxlength="8192" rows="3"></textarea>
                <label class="credential-favorite"><input type="checkbox" bind:checked={credentialFavorite} /> Favorite</label>
                <div class="credential-form-actions"><button class="primary-action" type="submit" disabled={credentialBusy || !credentialTitle.trim()}>{credentialBusy ? "Saving…" : "Save encrypted credential"}</button>{#if editingCredentialId}<button class="secondary-action" type="button" onclick={clearCredentialForm}>Cancel</button>{/if}</div>
              </form>
            </div>
          </div>
          {#if credentialMessage}<p class="vault-message" class:error={credentialMessageError} aria-live="polite">{credentialMessage}</p>{/if}
          <div class="vault-panel password-change-panel">
            <p class="eyebrow">ACCOUNT SECURITY</p><h3>Change master password</h3><p class="muted">All credential records are re-encrypted when the master password changes.</p>
            <form class="vault-form" onsubmit={changeMasterPassword}>
              <label for="new-master-password">New master password</label><input id="new-master-password" type="password" bind:value={newMasterPassword} minlength="12" maxlength="1024" autocomplete="new-password" required />
              <label for="confirm-new-master-password">Confirm new master password</label><input id="confirm-new-master-password" type="password" bind:value={confirmNewMasterPassword} minlength="12" maxlength="1024" autocomplete="new-password" required />
              <button class="primary-action" type="submit" disabled={vaultBusy}>Change master password</button>
            </form>
          </div>
        {/if}
        {#if vaultMessage}<p class="vault-message" class:error={vaultMessageError} aria-live="polite">{vaultMessage}</p>{/if}
      </section>
    {:else if page === "generator"}
      <section class="content">
        <div class="hero-card"><p class="eyebrow">CRYPTOGRAPHIC RANDOMNESS</p><h2>Password generator</h2><p class="muted">Generate strong passwords using the operating system's cryptographically secure random source. Character selection avoids modulo bias and guarantees every selected class appears at least once.</p></div>
        <div class="generator-card">
          <form onsubmit={generatePassword}>
            <label for="generator-length">Password length</label>
            <div class="length-control"><input id="generator-length" type="number" min="8" max="128" bind:value={generatorLength} /><span>8–128 characters</span></div>
            <fieldset class="generator-options">
              <legend>Include character types</legend>
              <label><input type="checkbox" bind:checked={includeLowercase} /> Lowercase letters (a–z)</label>
              <label><input type="checkbox" bind:checked={includeUppercase} /> Uppercase letters (A–Z)</label>
              <label><input type="checkbox" bind:checked={includeDigits} /> Numbers (0–9)</label>
              <label><input type="checkbox" bind:checked={includeSymbols} /> Symbols (!@#$…)</label>
            </fieldset>
            <button class="primary-action" type="submit" disabled={generatorBusy || !hasCharacterClass || generatorLength < 8 || generatorLength > 128}>{generatorBusy ? "Generating…" : "Generate password"}</button>
          </form>
          {#if generatedPassword}
            <div class="generated-result">
              <label for="generated-password">Generated password</label>
              <input id="generated-password" type="text" readonly value={generatedPassword} autocomplete="off" spellcheck="false" />
              <button class="secondary-action" type="button" onclick={copyGeneratedPassword}>Copy password</button>
            </div>
          {/if}
          {#if generatorMessage}<p class="generator-message" aria-live="polite">{generatorMessage}</p>{/if}
          <p class="settings-note">Generated passwords are held temporarily in the application interface. Leaving this screen clears the displayed value. Clipboard contents are not automatically cleared yet.</p>
        </div>
      </section>
    {:else if page === "backups"}
      <section class="content">
        <div class="hero-card"><p class="eyebrow">RECOVERY & PORTABILITY</p><h2>Encrypted backups</h2><p class="muted">Backups will use an independent password, salt, key derivation parameters, and authenticated encryption.</p></div>
        <div class="empty-state"><span class="feature-icon">◷</span><h3>Backup system in development</h3><p class="muted">Backup and restore will be enabled only after format and recovery tests pass.</p></div>
      </section>
    {:else}
      <section class="content">
        <div class="hero-card"><p class="eyebrow">PREFERENCES</p><h2>Settings</h2><p class="muted">Application preferences and security controls will be available here.</p></div>
        <div class="setting-line"><div><b>Appearance</b><p class="muted">Choose the application theme.</p></div><button class="secondary-action" onclick={() => applyTheme(!dark)}>{dark ? "Dark" : "Light"}</button></div>
        <div class="setting-line"><div><b>Automatic lock</b><p class="muted">Lock the vault after this period without keyboard, pointer, touch, or scroll activity.</p></div><select class="secondary-action" bind:value={autoLockMinutes} onchange={updateAutomaticLock} aria-label="Automatic lock interval"><option value={1}>1 minute</option><option value={5}>5 minutes</option><option value={10}>10 minutes</option><option value={15}>15 minutes</option><option value={30}>30 minutes</option></select></div>
        {#if autoLockMessage}<p class="settings-note" aria-live="polite">{autoLockMessage}</p>{/if}
        <p class="settings-note">Automatic locking is enforced by the Rust backend, including while the application is idle. The selected interval is stored as a local application preference.</p>
        <p class="settings-version">NEXUS-Q Password · 0.1.0 · Independent local-first application</p>
      </section>
    {/if}
  </main>
</div>
