<script lang="ts">
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { listen } from "@tauri-apps/api/event";
  import { open as openFileDialog, save as saveFileDialog } from "@tauri-apps/plugin-dialog";
  import { isLocale, localeNames, translate, type Locale } from "./lib/i18n";

  type Page = "overview" | "passwords" | "generator" | "backups" | "settings";
  type PasswordAssessment = { strength: "not_set" | "weak" | "fair" | "strong" | "very_strong"; reused: boolean };
  type CredentialPasswordInsight = { id: string; strength: PasswordAssessment["strength"]; reused: boolean };
  type CredentialRecord = {
    id: string; title: string; username: string; password: string; url: string;
    notes: string; category: string; tags: string[]; favorite: boolean;
    created_at: number; updated_at: number;
  };
  let page: Page = "overview";
  let locale: Locale = "en";
  let dark = false;
  let generatorLength = 24;
  let includeLowercase = true;
  let includeUppercase = true;
  let includeDigits = true;
  let includeSymbols = true;
  let excludeAmbiguous = false;
  let generatedPassword = "";
  let clipboardClearTimer: number | undefined;
  let clipboardValueToClear = "";
  let clipboardOperation = 0;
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
  let passwordInsights: Record<string, CredentialPasswordInsight> = {};
  let credentialPasswordAssessment: PasswordAssessment | null = null;
  let passwordAssessmentRequest = 0;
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
  let backupPassword = "";
  let confirmBackupPassword = "";
  let restoreBackupPassword = "";
  let backupBusy = false;
  let backupMessage = "";
  let backupMessageError = false;

  const navigation: { id: Page; icon: string; label: string }[] = [
    { id: "overview", icon: "◫", label: "Overview" },
    { id: "passwords", icon: "▤", label: "Passwords" },
    { id: "generator", icon: "✳", label: "Generator" },
    { id: "backups", icon: "◷", label: "Backups" },
  ];

  $: t = (key: string) => translate(locale, key);
  $: hasCharacterClass = includeLowercase || includeUppercase || includeDigits || includeSymbols;
  $: generatorAlphabetSize =
    (includeLowercase ? 26 - (excludeAmbiguous ? 1 : 0) : 0) +
    (includeUppercase ? 26 - (excludeAmbiguous ? 2 : 0) : 0) +
    (includeDigits ? 10 - (excludeAmbiguous ? 2 : 0) : 0) +
    (includeSymbols ? 23 : 0);
  $: estimatedEntropy = hasCharacterClass && generatorAlphabetSize > 1 &&
    Number(generatorLength) >= 8 && Number(generatorLength) <= 128
    ? Math.floor(Number(generatorLength) * Math.log2(generatorAlphabetSize))
    : 0;
  $: strengthLabel = estimatedEntropy < 40 ? t("Weak")
    : estimatedEntropy < 60 ? t("Fair")
    : estimatedEntropy < 80 ? t("Strong") : t("Very strong");
  $: reusedCredentialCount = Object.values(passwordInsights).filter((item) => item.reused).length;
  $: weakCredentialCount = Object.values(passwordInsights).filter((item) => item.strength === "weak").length;

  function changeLocale(value: string): void {
    if (!isLocale(value)) return;
    locale = value;
    document.documentElement.lang = value;
    localStorage.setItem("nexus-q-password-language", value);
  }

  function applyTheme(value: boolean): void {
    dark = value;
    document.body.classList.toggle("dark", value);
    document.documentElement.style.colorScheme = value ? "dark" : "light";
    localStorage.setItem("nexus-q-password-theme", value ? "dark" : "light");
  }

  function navigate(next: Page): void {
    if (next !== "backups") {
      backupPassword = "";
      confirmBackupPassword = "";
      restoreBackupPassword = "";
    }
    if (next !== "generator") {
      void clearGeneratedClipboard();
      generatedPassword = "";
      generatorMessage = "";
    }
    page = next;
  }

  async function generatePassword(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    generatorBusy = true;
    generatorMessage = "";
    void clearGeneratedClipboard();
    generatedPassword = "";
    try {
      generatedPassword = await invoke<string>("generate_password", {
        length: Number(generatorLength),
        lowercase: includeLowercase,
        uppercase: includeUppercase,
        digits: includeDigits,
        symbols: includeSymbols,
        excludeAmbiguous,
      });
    } catch {
      generatorMessage = t("The password could not be generated. Check the selected options and try again.");
    } finally {
      generatorBusy = false;
    }
  }

  async function exportEncryptedBackup(): Promise<void> {
    backupMessage = "";
    backupMessageError = false;
    if (backupPassword.length < 12) {
      backupMessage = t("Use a backup password with at least 12 characters.");
      backupMessageError = true;
      return;
    }
    if (backupPassword !== confirmBackupPassword) {
      backupMessage = t("The backup passwords do not match.");
      backupMessageError = true;
      return;
    }
    backupBusy = true;
    try {
      const destination = await saveFileDialog({
        title: t("Save encrypted backup"),
        defaultPath: "nexus-q-password-backup.nqbk",
        filters: [{ name: "NEXUS-Q encrypted backup", extensions: ["nqbk"] }],
      });
      if (!destination) return;
      await invoke("vault_backup_export", { backupPassword, destination });
      backupMessage = t("Encrypted backup created successfully.");
    } catch (error) {
      backupMessage = `${t("The backup could not be created.")} ${String(error)}`;
      backupMessageError = true;
    } finally {
      backupPassword = "";
      confirmBackupPassword = "";
      backupBusy = false;
    }
  }

  async function restoreEncryptedBackup(): Promise<void> {
    backupMessage = "";
    backupMessageError = false;
    if (restoreBackupPassword.length < 12) {
      backupMessage = t("Enter the backup password with at least 12 characters.");
      backupMessageError = true;
      return;
    }
    const confirmed = window.confirm(t("Restoring replaces every credential in the current vault. Continue?"));
    if (!confirmed) return;
    backupBusy = true;
    try {
      const selected = await openFileDialog({
        title: t("Select encrypted backup to restore"),
        multiple: false,
        directory: false,
        filters: [{ name: "NEXUS-Q encrypted backup", extensions: ["nqbk"] }],
      });
      if (!selected || Array.isArray(selected)) return;
      await invoke("vault_backup_restore", { backupPassword: restoreBackupPassword, source: selected });
      clearCredentialState();
      await refreshCredentials();
      backupMessage = t("Backup restored successfully. Your current vault password remains unchanged.");
    } catch (error) {
      backupMessage = `${t("The backup could not be restored. The current vault was not intentionally replaced.")} ${String(error)}`;
      backupMessageError = true;
    } finally {
      restoreBackupPassword = "";
      backupBusy = false;
    }
  }

  async function refreshVaultStatus(): Promise<void> {
    vaultLoading = true;
    try {
      vaultExists = await invoke<boolean>("vault_exists");
      vaultUnlocked = await invoke<boolean>("vault_is_unlocked");
      if (!vaultUnlocked) clearCredentialState();
    } catch {
      vaultMessage = t("The vault status could not be read. Restart the application and try again.");
      vaultMessageError = true;
    } finally {
      vaultLoading = false;
    }
  }

  async function updateAutomaticLock(): Promise<void> {
    try {
      await invoke("vault_set_idle_timeout", { seconds: autoLockMinutes * 60 });
      localStorage.setItem("nexus-q-password-auto-lock", String(autoLockMinutes));
      autoLockMessage = t("The vault will lock after {minutes} minutes without activity.").replace("{minutes}", String(autoLockMinutes));
    } catch {
      autoLockMessage = t("The automatic-lock interval could not be updated.");
    }
  }

  async function createVault(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    vaultMessage = "";
    vaultMessageError = false;
    if (masterPassword.length < 12) {
      vaultMessage = t("Use a master password with at least 12 characters.");
      vaultMessageError = true;
      return;
    }
    if (masterPassword !== confirmMasterPassword) {
      vaultMessage = t("The master passwords do not match.");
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
      vaultMessage = t("Your encrypted vault has been created and is unlocked on this device.");
    } catch {
      vaultMessage = t("The vault could not be created. Check available storage and try again.");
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
      vaultMessage = t("Vault unlocked. The derived encryption key is held in protected memory for this session.");
    } catch {
      vaultMessage = t("Unable to unlock the vault. Check the master password and try again.");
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
      vaultMessage = t("Vault locked. The active encryption key and displayed credential data have been cleared.");
    } catch {
      vaultMessage = t("The vault could not be locked. Please try again.");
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
      vaultMessage = t("Use a new master password with at least 12 characters.");
      vaultMessageError = true;
      return;
    }
    if (newMasterPassword !== confirmNewMasterPassword) {
      vaultMessage = t("The new master passwords do not match.");
      vaultMessageError = true;
      return;
    }
    vaultBusy = true;
    try {
      await invoke("vault_change_master_password", { newMasterPassword });
      vaultMessage = t("Master password changed successfully.");
    } catch {
      vaultMessage = t("The master password change could not be confirmed. If the save result was uncertain, the vault was locked; reopen it with the old or new password.");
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
    credentialPasswordAssessment = null;
    passwordAssessmentRequest += 1;
  }

  function clearCredentialState(): void {
    credentials = [];
    passwordInsights = {};
    credentialPasswordAssessment = null;
    passwordAssessmentRequest += 1;
    credentialSearch = "";
    revealedCredentialIds = [];
    backupPassword = "";
    confirmBackupPassword = "";
    restoreBackupPassword = "";
    clearCredentialForm();
  }

  async function refreshCredentials(): Promise<void> {
    if (!vaultUnlocked) { clearCredentialState(); return; }
    credentialBusy = true;
    try {
      credentials = await invoke<CredentialRecord[]>("vault_credentials_list", { search: credentialSearch });
      await refreshPasswordInsights();
    } catch {
      await refreshVaultStatus();
      credentialMessage = t("Credentials could not be loaded. The vault may have locked; unlock it and try again.");
      credentialMessageError = true;
      credentials = [];
    } finally {
      credentialBusy = false;
    }
  }

  async function refreshPasswordInsights(): Promise<void> {
    if (!vaultUnlocked) { passwordInsights = {}; return; }
    try {
      const insights = await invoke<CredentialPasswordInsight[]>("vault_password_insights");
      passwordInsights = Object.fromEntries(insights.map((item) => [item.id, item]));
    } catch {
      // Insight failures must never expose or log credential values.
      passwordInsights = {};
    }
  }

  function passwordStrengthLabel(strength: PasswordAssessment["strength"] | undefined): string {
    switch (strength) {
      case "weak": return t("Weak");
      case "fair": return t("Fair");
      case "strong": return t("Strong");
      case "very_strong": return t("Very strong");
      default: return t("Not set");
    }
  }

  async function assessCredentialPassword(): Promise<void> {
    const request = ++passwordAssessmentRequest;
    if (!vaultUnlocked || !credentialPassword) {
      credentialPasswordAssessment = null;
      return;
    }
    try {
      const result = await invoke<PasswordAssessment>("vault_password_assess", {
        password: credentialPassword,
        excludeId: editingCredentialId || null
      });
      if (request === passwordAssessmentRequest) credentialPasswordAssessment = result;
    } catch {
      if (request === passwordAssessmentRequest) credentialPasswordAssessment = null;
    }
  }

  function editCredential(item: CredentialRecord): void {
    passwordAssessmentRequest += 1;
    editingCredentialId = item.id;
    credentialTitle = item.title;
    credentialUsername = item.username;
    credentialPassword = item.password;
    credentialUrl = item.url;
    credentialNotes = item.notes;
    credentialCategory = item.category;
    credentialTags = item.tags.join(", ");
    credentialFavorite = item.favorite;
    credentialPasswordAssessment = passwordInsights[item.id]
      ? { strength: passwordInsights[item.id].strength, reused: passwordInsights[item.id].reused }
      : null;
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
      await refreshPasswordInsights();
      clearCredentialForm();
      credentialMessage = t("Credential saved in the encrypted vault.");
    } catch {
      await refreshVaultStatus();
      credentialMessage = t("Credential could not be saved. If the save result was uncertain, the vault was locked; reopen it before continuing.");
      credentialMessageError = true;
    } finally {
      credentialBusy = false;
    }
  }

  async function deleteCredential(id: string): Promise<void> {
    if (!vaultUnlocked || !window.confirm(t("Delete this credential permanently from the vault?"))) return;
    credentialBusy = true;
    credentialMessage = "";
    try {
      credentials = await invoke<CredentialRecord[]>("vault_credential_delete", { id });
      await refreshPasswordInsights();
      if (editingCredentialId === id) clearCredentialForm();
      revealedCredentialIds = revealedCredentialIds.filter((item) => item !== id);
      credentialMessage = t("Credential deleted from the encrypted vault.");
      credentialMessageError = false;
    } catch {
      await refreshVaultStatus();
      credentialMessage = t("Credential could not be deleted. Reopen the vault if the save outcome was uncertain.");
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
      credentialMessage = t("Favorite status could not be saved.");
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

  function cancelClipboardExpiry(): void {
    if (clipboardClearTimer !== undefined) window.clearTimeout(clipboardClearTimer);
    clipboardClearTimer = undefined;
    clipboardOperation += 1;
  }

  async function clearClipboardIfUnchanged(expected: string): Promise<void> {
    try {
      const current = await navigator.clipboard.readText();
      if (current === expected) await navigator.clipboard.writeText("");
      if (clipboardValueToClear === expected) clipboardValueToClear = "";
    } catch {
      // Clipboard read permissions vary by WebView and desktop session. Never
      // overwrite content when comparison is unavailable; explain the limitation.
      if (clipboardValueToClear === expected) {
        generatorMessage = t("Clipboard could not be checked. Clear the copied password manually.");
      }
    }
  }

  async function clearGeneratedClipboard(expected = clipboardValueToClear): Promise<void> {
    if (!expected) return;
    cancelClipboardExpiry();
    await clearClipboardIfUnchanged(expected);
  }

  async function copyGeneratedPassword(): Promise<void> {
    if (!generatedPassword) return;
    await clearGeneratedClipboard();
    cancelClipboardExpiry();
    const operation = clipboardOperation;
    const value = generatedPassword;
    clipboardValueToClear = value;
    try {
      await navigator.clipboard.writeText(value);
      if (operation !== clipboardOperation) {
        // Navigation or a newer clipboard action happened while writeText was
        // pending. Clear only if this exact value is still on the clipboard.
        await clearClipboardIfUnchanged(value);
        return;
      }
      clipboardClearTimer = window.setTimeout(() => {
        if (operation === clipboardOperation) void clearGeneratedClipboard(value);
      }, 30_000);
      generatorMessage = t("Copied to clipboard. It will be cleared after 30 seconds if it is still unchanged.");
    } catch {
      if (operation === clipboardOperation) {
        clipboardValueToClear = "";
        generatorMessage = t("Clipboard access is unavailable. Select and copy the password manually.");
      }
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
      vaultMessage = t("Vault locked. Displayed credential data has been cleared.");
      vaultMessageError = false;
    }).then((unlisten) => { unlistenVaultLocked = unlisten; });

    const savedLocale = localStorage.getItem("nexus-q-password-language") ?? "en";
    changeLocale(isLocale(savedLocale) ? savedLocale : "en");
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
            vaultMessage = t("Vault locked automatically after inactivity.");
            vaultMessageError = false;
          }
        }
      } catch {
        // Keep the last known status; the next poll can recover transient IPC errors.
      }
    }, 2000);
    const clearOnClose = (): void => { void clearGeneratedClipboard(); };
    window.addEventListener("beforeunload", clearOnClose);
    return () => {
      void clearGeneratedClipboard();
      if (clipboardClearTimer !== undefined) window.clearTimeout(clipboardClearTimer);
      window.removeEventListener("beforeunload", clearOnClose);
      unlistenVaultLocked?.();
      activityEvents.forEach((event) => window.removeEventListener(event, reportActivity));
      window.clearInterval(statusTimer);
    };
  });
</script>

<svelte:head>
  <title>NEXUS-Q Password</title>
</svelte:head>

<a class="skip-link" href="#main-content">{t("Skip to main content")}</a>

<div class="app-layout">
  <aside class="sidebar">
    <div class="side-brand">
      <a class="side-brand-link" href="#main-content" onclick={() => navigate("overview")}>
        <img src="/assets/nexus-q-mark.png" alt="" />
        <span><b>NEXUS-Q <strong>Password</strong></b><small>{t("LOCAL CREDENTIAL VAULT")}</small></span>
      </a>
      <button class="icon-button brand-theme-toggle" type="button" onclick={() => applyTheme(!dark)} aria-label={dark ? t("Switch to light theme") : t("Switch to dark theme")} title={dark ? t("Switch to light theme") : t("Switch to dark theme")}>{dark ? "☼" : "◐"}</button>
    </div>

    <div class="side-label">{t("WORKSPACE")}</div>
    <nav class="side-nav" aria-label={t("Main navigation")}>
      {#each navigation as item}
        <button class:active={page === item.id} class="nav-item" onclick={() => navigate(item.id)} aria-current={page === item.id ? "page" : undefined}>
          <span class="nav-icon" aria-hidden="true">{item.icon}</span><span class="nav-label">{t(item.label)}</span>
        </button>
      {/each}
    </nav>

    <div class="sidebar-spacer"></div>
    <nav class="side-nav settings-nav" aria-label={t("Settings")}>
      <button class:active={page === "settings"} class="nav-item" onclick={() => navigate("settings")} aria-current={page === "settings" ? "page" : undefined}>
        <span class="nav-icon" aria-hidden="true">⚙</span><span class="nav-label">{t("Settings")}</span>
      </button>
    </nav>
    <div class="vault-status" class:unlocked={vaultUnlocked} role="status" aria-live="polite">
      <i aria-hidden="true"></i><span><b>{vaultUnlocked ? t("Vault unlocked") : vaultExists ? t("Vault locked") : t("Vault not created")}</b><small>{t("Local storage")} · {vaultUnlocked ? t("session active") : t("locked")}</small></span>
    </div>
    <div class="version">{t("VERSION 0.1.0 · DEVELOPMENT")}</div>
  </aside>

  <main id="main-content" class="main-area" tabindex="-1">
    <header class="topbar">
      <div>
        <p class="eyebrow">{t("NEXUS-Q / PASSWORD")}</p>
        <h1 aria-live="polite" aria-atomic="true">{t(navigation.find((item) => item.id === page)?.label ?? "Settings")}</h1>
      </div>
      <div class="top-actions">
        <span class="status-pill">{t("LOCAL-FIRST · OFFLINE")}</span>
        <label class="sr-only" for="language-select">{t("Language")}</label>
        <select id="language-select" class="language-select" aria-label={t("Language")} value={locale} onchange={(event) => changeLocale(event.currentTarget.value)}>
          {#each Object.entries(localeNames) as [code, label]}<option value={code}>{label}</option>{/each}
        </select>
      </div>
    </header>

    {#if page === "overview"}
      <section class="content">
        <div class="hero-card overview-hero">
          <p class="eyebrow">{t("PRIVATE BY DESIGN")}</p>
          <h2>{t("Your credentials.")}<br /><span>{t("Under your control.")}</span></h2>
          <p class="muted">{t("A local password vault designed around privacy, authenticated encryption, and control that stays on your device.")}</p>
          <div class="meta-row"><span><b>{t("01")}</b>{t(" Local encrypted vault")}</span><span><b>{t("02")}</b>{t(" Master-password protection")}</span><span><b>{t("03")}</b>{t(" No cloud account")}</span></div>
        </div>
        <div class="action-grid">
          <button class="action-card" onclick={() => navigate("passwords")}>
            <span class="feature-icon" aria-hidden="true">▤</span><h3>{t("Credential vault")}</h3><p>{t("Store, organize, search, and manage your credentials in an encrypted local vault.")}</p>
          </button>
          <button class="action-card" onclick={() => navigate("generator")}>
            <span class="feature-icon" aria-hidden="true">✳</span><h3>{t("Password generator")}</h3><p>{t("Create strong, cryptographically random passwords with configurable rules.")}</p>
          </button>
        </div>
        <div class="notice"><b>{t("Development build")}</b><p>{t("The security architecture and application shell are being established. Do not store real credentials in this development version.")}</p></div>
      </section>
    {:else if page === "passwords"}
      <section class="content">
        <div class="hero-card"><p class="eyebrow">{t("YOUR LOCAL VAULT")}</p><h2>{t("Credential vault")}</h2><p class="muted">{t("Credentials, categories, tags and favorites are serialized as one versioned document and stored only inside the authenticated encrypted vault.")}</p></div>
        {#if vaultLoading}
          <div class="empty-state"><h3>{t("Checking vault status…")}</h3><p class="muted">{t("Reading the local vault state securely.")}</p></div>
        {:else if !vaultUnlocked}
          {#if vaultExists}
            <div class="vault-panel">
              <div class="vault-panel-heading"><span class="feature-icon" aria-hidden="true">▣</span><div><h3>{t("Unlock your vault")}</h3><p class="muted">{t("Enter your master password to access encrypted credentials.")}</p></div></div>
              <form class="vault-form" onsubmit={unlockVault}>
                <label for="master-password">{t("Master password")}</label><input id="master-password" type="password" bind:value={masterPassword} maxlength="1024" autocomplete="current-password" required />
                <button class="primary-action" type="submit" disabled={vaultBusy || !masterPassword}>{vaultBusy ? t("Unlocking…") : t("Unlock vault")}</button>
              </form>
            </div>
          {:else}
            <div class="vault-panel">
              <div class="vault-panel-heading"><span class="feature-icon" aria-hidden="true">＋</span><div><h3>{t("Create your encrypted vault")}</h3><p class="muted">{t("Choose a strong master password. It cannot be recovered if you forget it.")}</p></div></div>
              <form class="vault-form" onsubmit={createVault}>
                <label for="create-master-password">{t("Master password")}</label><input id="create-master-password" type="password" bind:value={masterPassword} minlength="12" maxlength="1024" autocomplete="new-password" required />
                <label for="confirm-master-password">{t("Confirm master password")}</label><input id="confirm-master-password" type="password" bind:value={confirmMasterPassword} minlength="12" maxlength="1024" autocomplete="new-password" required />
                <p class="form-hint">{t("Use at least 12 characters. A longer unique passphrase is recommended.")}</p>
                <button class="primary-action" type="submit" disabled={vaultBusy || !masterPassword || !confirmMasterPassword}>{vaultBusy ? t("Creating vault…") : t("Create encrypted vault")}</button>
              </form>
            </div>
          {/if}
        {:else}
          <div class="credential-toolbar">
            <form class="credential-search" onsubmit={(event) => { event.preventDefault(); void refreshCredentials(); }}>
              <label class="sr-only" for="credential-search">{t("Search credentials")}</label>
              <input id="credential-search" type="search" bind:value={credentialSearch} placeholder={t("Search title, username, URL, notes, category or tag")} />
              <button class="secondary-action" type="submit" disabled={credentialBusy}>{t("Search")}</button>
            </form>
            <button class="secondary-action" type="button" onclick={() => { clearCredentialForm(); credentialMessage = ""; }}>{t("New credential")}</button>
            <button class="secondary-action danger-action" type="button" onclick={lockVault} disabled={vaultBusy}>{t("Lock vault")}</button>
          </div>
          <div class="credential-insight-summary">
            <div><b>{t("Local password checks")}</b><span>{t("Quality and exact reuse are checked only inside this unlocked vault. Passwords are never sent to online services.")}</span></div>
            <div class="credential-insight-counts"><span>{weakCredentialCount} {t("weak credentials")}</span><span>{reusedCredentialCount} {t("credentials with reused passwords")}</span></div>
          </div>
          <div class="credential-layout">
            <div class="credential-list-panel">
              <div class="section-heading"><div><h3>{t("Saved credentials")}</h3><p class="muted">{credentials.length} {t("shown · encrypted at rest")}</p></div></div>
              {#if credentialBusy}
                <div class="empty-state"><p class="muted">{t("Working with encrypted vault…")}</p></div>
              {:else if credentials.length === 0}
                <div class="empty-state"><h3>{t("No credentials found")}</h3><p class="muted">{t("Create your first credential or adjust the search.")}</p></div>
              {:else}
                <div class="credential-list">
                  {#each credentials as item (item.id)}
                    <article class="credential-card">
                      <div class="credential-card-top"><div><h4>{item.title}</h4><p>{item.username || t("No username")}</p></div><button class="favorite-button" type="button" aria-label={item.favorite ? t("Remove favorite") : t("Add favorite")} aria-pressed={item.favorite} onclick={() => void toggleFavorite(item)} disabled={credentialBusy}>{item.favorite ? "★" : "☆"}</button></div>
                      <div class="credential-meta">{#if item.category}<span>{item.category}</span>{/if}{#each item.tags as tag}<span>#{tag}</span>{/each}</div>
                      {#if passwordInsights[item.id]}
                        <div class="credential-insights"><span>{t("Quality")}: {passwordStrengthLabel(passwordInsights[item.id].strength)}</span>{#if passwordInsights[item.id].reused}<strong>{t("Reused password")}</strong>{/if}</div>
                      {/if}
                      <div class="credential-secret"><code id={`credential-password-${item.id}`}>{revealedCredentialIds.includes(item.id) ? item.password : "••••••••••••"}</code><button class="secondary-action" type="button" aria-label={`${revealedCredentialIds.includes(item.id) ? t("Hide password for") : t("Show password for")} ${item.title}`} aria-controls={`credential-password-${item.id}`} aria-expanded={revealedCredentialIds.includes(item.id)} onclick={() => toggleCredentialReveal(item.id)}>{revealedCredentialIds.includes(item.id) ? t("Hide") : t("Reveal")}</button></div>
                      {#if item.url}<a class="credential-url" href={item.url} target="_blank" rel="noreferrer" aria-label={`${t("Open website in a new tab")} ${item.title}`}>{item.url}</a>{/if}
                      <div class="credential-actions"><button class="secondary-action" type="button" onclick={() => editCredential(item)} disabled={credentialBusy}>{t("Edit")}</button><button class="secondary-action danger-action" type="button" onclick={() => void deleteCredential(item.id)} disabled={credentialBusy}>{t("Delete")}</button></div>
                    </article>
                  {/each}
                </div>
              {/if}
            </div>
            <div class="credential-editor">
              <p class="eyebrow">{editingCredentialId ? t("EDIT ENTRY") : t("NEW ENTRY")}</p><h3>{editingCredentialId ? t("Edit credential") : t("Add credential")}</h3>
              <form class="credential-form" onsubmit={saveCredential}>
                <label for="credential-title">{t("Title *")}</label><input id="credential-title" bind:value={credentialTitle} maxlength="120" required />
                <label for="credential-username">{t("Username / email")}</label><input id="credential-username" bind:value={credentialUsername} maxlength="512" autocomplete="off" />
                <label for="credential-password">{t("Password")}</label><input id="credential-password" type="password" bind:value={credentialPassword} onblur={() => void assessCredentialPassword()} maxlength="4096" autocomplete="new-password" />
                {#if credentialPasswordAssessment}
                  <div class="credential-insights"><span>{t("Estimated quality")}: {passwordStrengthLabel(credentialPasswordAssessment.strength)}</span>{#if credentialPasswordAssessment.reused}<strong>{t("This password is already used in this vault.")}</strong>{/if}</div>
                {/if}
                <label for="credential-url">{t("Website URL")}</label><input id="credential-url" type="url" bind:value={credentialUrl} maxlength="2048" placeholder="https://" />
                <label for="credential-category">{t("Category")}</label><input id="credential-category" bind:value={credentialCategory} maxlength="64" placeholder={t("Personal, Work, Finance…")} />
                <label for="credential-tags">{t("Tags")}</label><input id="credential-tags" bind:value={credentialTags} placeholder={t("Comma-separated tags")} />
                <label for="credential-notes">{t("Notes")}</label><textarea id="credential-notes" bind:value={credentialNotes} maxlength="8192" rows="3"></textarea>
                <label class="credential-favorite"><input type="checkbox" bind:checked={credentialFavorite} /> {t("Favorite")}</label>
                <div class="credential-form-actions"><button class="primary-action" type="submit" disabled={credentialBusy || !credentialTitle.trim()}>{credentialBusy ? t("Saving…") : t("Save encrypted credential")}</button>{#if editingCredentialId}<button class="secondary-action" type="button" onclick={clearCredentialForm}>{t("Cancel")}</button>{/if}</div>
              </form>
            </div>
          </div>
          {#if credentialMessage}<p class="vault-message" class:error={credentialMessageError} aria-live="polite">{credentialMessage}</p>{/if}
          <div class="vault-panel password-change-panel">
            <p class="eyebrow">{t("ACCOUNT SECURITY")}</p><h3>{t("Change master password")}</h3><p class="muted">{t("All credential records are re-encrypted when the master password changes.")}</p>
            <form class="vault-form" onsubmit={changeMasterPassword}>
              <label for="new-master-password">{t("New master password")}</label><input id="new-master-password" type="password" bind:value={newMasterPassword} minlength="12" maxlength="1024" autocomplete="new-password" required />
              <label for="confirm-new-master-password">{t("Confirm new master password")}</label><input id="confirm-new-master-password" type="password" bind:value={confirmNewMasterPassword} minlength="12" maxlength="1024" autocomplete="new-password" required />
              <button class="primary-action" type="submit" disabled={vaultBusy}>{t("Change master password")}</button>
            </form>
          </div>
        {/if}
        {#if vaultMessage}<p class="vault-message" class:error={vaultMessageError} aria-live="polite">{vaultMessage}</p>{/if}
      </section>
    {:else if page === "generator"}
      <section class="content">
        <div class="hero-card"><p class="eyebrow">{t("CRYPTOGRAPHIC RANDOMNESS")}</p><h2>{t("Password generator")}</h2><p class="muted">{t("Generate strong passwords using the operating system's cryptographically secure random source. Character selection avoids modulo bias and guarantees every selected class appears at least once.")}</p></div>
        <div class="generator-card">
          <form onsubmit={generatePassword}>
            <label for="generator-length">{t("Password length")}</label>
            <div class="length-control"><input id="generator-length" type="number" min="8" max="128" bind:value={generatorLength} /><span>{t("8–128 characters")}</span></div>
            <fieldset class="generator-options">
              <legend>{t("Include character types")}</legend>
              <label><input type="checkbox" bind:checked={includeLowercase} /> {t("Lowercase letters (a–z)")}</label>
              <label><input type="checkbox" bind:checked={includeUppercase} /> {t("Uppercase letters (A–Z)")}</label>
              <label><input type="checkbox" bind:checked={includeDigits} /> {t("Numbers (0–9)")}</label>
              <label><input type="checkbox" bind:checked={includeSymbols} /> {t("Symbols (!@#$…)")}</label>
              <label class="generator-option-wide"><input type="checkbox" bind:checked={excludeAmbiguous} /> {t("Exclude ambiguous characters (I, l, 1, O, 0)")}</label>
            </fieldset>
            <div class="strength-guidance" aria-live="polite">
              <div><span>{t("Estimated strength")}</span><b>{strengthLabel}</b></div>
              <div><strong>{estimatedEntropy} {t("estimated bits")}</strong><span>{t("Approximation based on length and selected alphabet size.")}</span></div>
            </div>
            <button class="primary-action" type="submit" disabled={generatorBusy || !hasCharacterClass || generatorLength < 8 || generatorLength > 128}>{generatorBusy ? t("Generating…") : t("Generate password")}</button>
          </form>
          {#if generatedPassword}
            <div class="generated-result">
              <label for="generated-password">{t("Generated password")}</label>
              <input id="generated-password" type="text" readonly value={generatedPassword} autocomplete="off" spellcheck="false" />
              <button class="secondary-action" type="button" onclick={copyGeneratedPassword}>{t("Copy password")}</button>
            </div>
          {/if}
          {#if generatorMessage}<p class="generator-message" aria-live="polite">{generatorMessage}</p>{/if}
          <p class="settings-note">{t("Leaving this screen clears the displayed password and attempts to clear the clipboard immediately. Copied passwords expire after 30 seconds if the clipboard still contains the same value.")}</p>
        </div>
      </section>
    {:else if page === "backups"}
      <section class="content">
        <div class="hero-card"><p class="eyebrow">{t("RECOVERY & PORTABILITY")}</p><h2>{t("Encrypted backups")}</h2><p class="muted">{t("Create a portable encrypted snapshot protected by a backup password independent from your vault password. The backup uses its own random salt, nonce, and Argon2id key derivation.")}</p></div>
        {#if !vaultUnlocked}
          <div class="empty-state"><span class="feature-icon" aria-hidden="true">◷</span><h3>{t("Unlock your vault first")}</h3><p class="muted">{t("Backup and restore are available only while your vault is unlocked.")}</p></div>
        {:else}
          <div class="backup-card">
            <div><p class="eyebrow">{t("EXPORT")}</p><h3>{t("Create encrypted backup")}</h3><p class="muted">{t("Choose a separate backup password. You will need it to restore this file; it cannot be recovered if forgotten.")}</p></div>
            <form class="backup-form" onsubmit={(event) => { event.preventDefault(); void exportEncryptedBackup(); }}>
              <label>{t("Backup password")}<input type="password" bind:value={backupPassword} minlength="12" maxlength="1024" autocomplete="new-password" required /></label>
              <label>{t("Confirm backup password")}<input type="password" bind:value={confirmBackupPassword} minlength="12" maxlength="1024" autocomplete="new-password" required /></label>
              <button class="primary-action" type="submit" disabled={backupBusy}>{backupBusy ? t("Working…") : t("Save encrypted backup")}</button>
            </form>
          </div>
          <div class="backup-card">
            <div><p class="eyebrow">{t("RESTORE")}</p><h3>{t("Restore encrypted backup")}</h3><p class="muted">{t("The backup is fully authenticated and its credential schema validated before the current vault is replaced. Your current vault master password remains unchanged.")}</p></div>
            <form class="backup-form" onsubmit={(event) => { event.preventDefault(); void restoreEncryptedBackup(); }}>
              <label>{t("Backup password")}<input type="password" bind:value={restoreBackupPassword} minlength="12" maxlength="1024" autocomplete="current-password" required /></label>
              <button class="secondary-action" type="submit" disabled={backupBusy}>{backupBusy ? t("Working…") : t("Choose backup and restore")}</button>
            </form>
          </div>
        {/if}
        {#if backupMessage}<p class:message-error={backupMessageError} class="backup-message" aria-live="polite">{backupMessage}</p>{/if}
        <p class="settings-note">{t("Keep backup files and their independent password in separate safe locations. Anyone with both can access the credentials. Restoring replaces the vault contents on this device.")}</p>
      </section>
    {:else}
      <section class="content">
        <div class="hero-card"><p class="eyebrow">{t("PREFERENCES")}</p><h2>{t("Settings")}</h2><p class="muted">{t("Application preferences and security controls will be available here.")}</p></div>
        <div class="setting-line"><div><b>{t("Appearance")}</b><p class="muted">{t("Choose the application theme.")}</p></div><button class="secondary-action" onclick={() => applyTheme(!dark)}>{dark ? t("Dark") : t("Light")}</button></div>
        <div class="setting-line"><div><b>{t("Automatic lock")}</b><p class="muted">{t("Lock the vault after this period without keyboard, pointer, touch, or scroll activity.")}</p></div><select class="secondary-action" bind:value={autoLockMinutes} onchange={updateAutomaticLock} aria-label={t("Automatic lock interval")}><option value={1}>{t("1 minute")}</option><option value={5}>{t("5 minutes")}</option><option value={10}>{t("10 minutes")}</option><option value={15}>{t("15 minutes")}</option><option value={30}>{t("30 minutes")}</option></select></div>
        {#if autoLockMessage}<p class="settings-note" aria-live="polite">{autoLockMessage}</p>{/if}
        <p class="settings-note">{t("Automatic locking is enforced by the Rust backend, including while the application is idle. The selected interval is stored as a local application preference.")}</p>
        <p class="settings-version">{t("NEXUS-Q Password · 0.1.0 · Independent local-first application")}</p>
      </section>
    {/if}
  </main>
</div>
