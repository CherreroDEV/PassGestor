// Único punto de contacto con Rust. Los tipos reflejan src-tauri/src/dto.rs.
import { invoke } from "@tauri-apps/api/core";

export type Kind = "login" | "api_key" | "secure_note";
export type Environment = "dev" | "staging" | "prod" | { custom: string };
export type Theme = "dark" | "light";

export interface Status {
  open: boolean;
  vaultName: string | null;
  hasRecovery: boolean;
  lockReason: "manual" | "idle" | "minimized" | "hidden" | "system" | null;
  portable: boolean;
  theme: Theme;
  tray: boolean;
  version: string;
}
export interface VaultRef { ref: string; name: string }
export interface NewKey { recoveryKey: string | null; helloRevoked: boolean }
export interface HelloStatus { available: boolean; enabled: boolean; expired: boolean; maxDays: number }
export interface Security {
  autolock_secs: number;
  clipboard_secs: number;
  lock_on_minimize: boolean;
  block_capture: boolean;
}
export interface Summary {
  id: string;
  kind: Kind;
  title: string;
  subtitle: string;
  category: string;
  tags: string[];
  favorite: boolean;
  hasTotp: boolean;
  hasVariable: boolean;
  environment: string | null;
  expiresAt: number | null;
  modifiedAt: number;
}
export interface Filter {
  kind?: Kind;
  favorites?: boolean;
  category?: string;
  tag?: string;
  group?: string;
  ungrouped?: boolean;
  email?: string;
  environment?: string;
}
export const COLORS = ["none", "red", "orange", "green", "teal", "blue", "purple", "pink"] as const;
export type GroupColor = (typeof COLORS)[number];
export interface Group { id: string; name: string; description: string; color: GroupColor; count: number }
export interface Overview {
  groups: Group[];
  ungrouped: number;
  emails: { email: string; count: number }[];
  environments: string[];
}
export interface Past { replacedAt: number; keyId: string; hasRefreshToken: boolean }
export interface LoginDetail {
  type: "login";
  username: string;
  hasPassword: boolean;
  entropyBits: number | null;
  passwordChangedAt: number;
  urls: string[];
  hasTotp: boolean;
  history: Past[];
}
export interface ApiKeyDetail {
  type: "api_key";
  provider: string;
  environment: Environment;
  variable: string;
  keyId: string;
  hasSecret: boolean;
  hasRefreshToken: boolean;
  scopes: string[];
  expiresAt: number | null;
  secretChangedAt: number;
  history: Past[];
}
export interface NoteDetail { type: "secure_note"; hasContent: boolean; lines: number }
export interface Detail {
  id: string;
  title: string;
  category: string;
  tags: string[];
  favorite: boolean;
  hasNotes: boolean;
  createdAt: number;
  modifiedAt: number;
  custom: { id: string; label: string; hidden: boolean; value: string | null }[];
  groups: string[];
  data: LoginDetail | ApiKeyDetail | NoteDetail;
}
export type Field =
  | { name: "username" | "password" | "notes" | "key_id" | "secret" | "refresh_token" | "env_line" | "content" }
  | { name: "custom"; id: string }
  | { name: "history" | "history_refresh_token"; index: number };

/** En los secretos, `null` conserva el valor actual. */
export interface Patch {
  title: string;
  category: string;
  tags: string[];
  favorite: boolean;
  notes: string | null;
  custom: { id: string | null; label: string; hidden: boolean; value: string | null }[];
  groups: string[];
  data:
    | { login: { username: string; password: string | null; urls: string[]; totp: string | null } }
    | {
        api_key: {
          provider: string;
          environment: Environment;
          variable: string;
          keyId: string;
          secret: string | null;
          refreshToken: string | null;
          scopes: string[];
          expiresAt: number | null;
        };
      }
    | { secure_note: { content: string | null } };
}
export interface Report { reused: string[][]; weak: string[]; old: string[]; expired: string[]; expiring: string[] }
export interface Made { value: string; entropyBits: number }
export interface PasswordOptions {
  length: number;
  upper: boolean;
  lower: boolean;
  digits: boolean;
  symbols: string;
  excludeAmbiguous: boolean;
  /** Caracteres que el usuario no quiere en sus contraseñas. */
  exclude: string;
}
export interface PassphraseOptions {
  spanish: boolean;
  words: number;
  separator: string;
  capitalize: boolean;
  number: boolean;
}
export interface Preview { format: string; count: number; skipped: number; invalidTotp: number }

export const api = {
  status: () => invoke<Status>("app_status"),
  setTheme: (theme: Theme) => invoke<void>("theme_set", { theme }),
  setTray: (enabled: boolean) => invoke<void>("tray_set", { enabled }),
  touch: () => invoke<void>("session_touch"),
  recent: () => invoke<VaultRef[]>("vault_list_recent"),
  forget: (reference: string) => invoke<void>("vault_forget_recent", { reference }),
  chooseExisting: () => invoke<VaultRef | null>("vault_choose_existing"),
  chooseNew: () => invoke<VaultRef | null>("vault_choose_new"),
  create: (reference: string, password: string, withRecovery: boolean) =>
    invoke<NewKey>("vault_create", { reference, password, withRecovery }),
  unlock: (reference: string, password: string) => invoke<boolean>("vault_unlock", { reference, password }),
  recover: (reference: string, recoveryKey: string, newPassword: string) =>
    invoke<NewKey>("vault_recover", { reference, recoveryKey, newPassword }),
  lock: () => invoke<void>("vault_lock"),
  changePassword: (current: string, next: string) => invoke<NewKey>("vault_change_password", { current, next }),
  setRecovery: (password: string, enabled: boolean) => invoke<NewKey>("vault_set_recovery", { password, enabled }),
  upgradeKdf: (password: string, memoryMib: number, passes: number) =>
    invoke<void>("vault_upgrade_kdf", { password, memoryMib, passes }),
  /** Sin referencia, consulta la bóveda abierta. */
  hello: (reference: string | null) => invoke<HelloStatus>("hello_status", { reference }),
  helloEnable: (password: string, maxDays: number) => invoke<void>("hello_enable", { password, maxDays }),
  helloDisable: () => invoke<void>("hello_disable"),
  helloDays: (maxDays: number) => invoke<void>("hello_set_days", { maxDays }),
  helloUnlock: (reference: string) => invoke<boolean>("hello_unlock", { reference }),
  backups: (reference: string) => invoke<{ id: number }[]>("backup_list", { reference }),
  restoreBackup: (reference: string, id: number, password: string) =>
    invoke<void>("backup_restore", { reference, id, password }),
  purgeBackups: (password: string) => invoke<number>("backup_purge", { password }),
  query: (text: string, filter: Filter) => invoke<Summary[]>("entry_query", { text, filter }),
  get: (id: string) => invoke<Detail>("entry_get", { id }),
  reveal: (id: string, field: Field) => invoke<string>("entry_reveal", { id, field }),
  save: (id: string | null, patch: Patch) => invoke<string>("entry_save", { id, patch }),
  remove: (id: string) => invoke<void>("entry_delete", { id }),
  overview: () => invoke<Overview>("vault_overview"),
  saveGroup: (id: string | null, name: string, description: string, color: GroupColor) =>
    invoke<string>("group_save", { id, name, description, color }),
  removeGroup: (id: string) => invoke<void>("group_delete", { id }),
  reorderGroups: (order: string[]) => invoke<void>("group_reorder", { order }),
  setGroups: (id: string, groups: string[]) => invoke<void>("entry_set_groups", { id, groups }),
  totp: (id: string) => invoke<{ code: string; remaining: number; period: number }>("totp_code", { id }),
  /** El secreto va de Rust al portapapeles sin pasar por aquí. `null` copia el código 2FA. */
  copy: (id: string, field: Field | null) => invoke<number>("clipboard_copy", { id, field }),
  copyText: (text: string) => invoke<number>("clipboard_copy_text", { text }),
  password: (options: PasswordOptions) => invoke<Made>("generate_password", { options }),
  passphrase: (options: PassphraseOptions) => invoke<Made>("generate_passphrase", { options }),
  strength: (text: string) => invoke<{ score: number; estimatedBits: number }>("password_strength", { text }),
  health: (maxAgeDays: number) => invoke<Report>("health_report", { maxAgeDays }),
  importOpen: () => invoke<Preview | null>("import_open"),
  importCommit: () => invoke<number>("import_commit"),
  importCancel: () => invoke<void>("import_cancel"),
  exportEncrypted: (current: string, exportPassword: string) =>
    invoke<string | null>("export_encrypted", { current, exportPassword }),
  settings: () => invoke<Security>("settings_get"),
  updateSettings: (security: Security) => invoke<void>("settings_update", { security }),
};

export const ERRORS: Record<string, string> = {
  locked: "La bóveda está bloqueada. Desbloquéala para continuar.",
  clipboard: "Otro programa está usando el portapapeles. Inténtalo de nuevo.",
  not_a_vault: "Ese archivo no es una bóveda de PassGestor.",
  too_new: "Esta bóveda se creó con una versión más reciente. Actualiza PassGestor para abrirla.",
  unlock_failed: "Contraseña o clave incorrecta. Revisa mayúsculas y distribución del teclado.",
  damaged: "La bóveda está dañada o alguien la ha modificado. Puedes restaurar una copia de seguridad.",
  tray: "Windows no ha permitido mostrar el icono. Al cerrar la ventana, el programa se cerrará como siempre.",
  hello_canceled: "Windows Hello se ha cancelado. Inténtalo de nuevo o escribe la contraseña maestra.",
  hello_unavailable: "Windows Hello no está disponible ahora. Escribe la contraseña maestra.",
  hello_expired: "Hoy toca escribir la contraseña maestra. Después podrás volver a usar Windows Hello.",
  hello_stale: "Windows Hello ya no sirve para esta bóveda. Ábrela con la contraseña maestra y vuelve a activarlo en Ajustes.",
  no_recovery: "Esta bóveda no tiene clave de recuperación.",
  bad_recovery_key: "La clave de recuperación tiene algún carácter mal copiado. Son 9 grupos de 4.",
  weak_password: "Contraseña demasiado débil. Usa al menos 12 caracteres poco predecibles; varias palabras al azar funcionan bien.",
  invalid_input: "Hay un dato no válido",
  too_large: "El contenido supera el tamaño máximo.",
  in_use: "Esa bóveda ya está abierta en otra ventana o proceso. Ciérrala allí primero.",
  conflict: "Otro programa ha modificado el archivo de la bóveda, así que no se ha sobrescrito. Bloquea y vuelve a abrirla.",
  already_exists: "Ya existe un archivo con ese nombre. Elige otro.",
  not_found: "No se encuentra. Puede que se haya movido o eliminado.",
  network_location: "Las carpetas de red no están permitidas. Usa un disco local o un USB.",
  unknown_import: "No se reconoce el formato. Exporta en CSV o JSON desde KeePass, KeePassXC o Bitwarden.",
  encrypted_import: "Esa exportación está cifrada. Expórtala sin cifrar e impórtala de nuevo.",
  out_of_memory: "No hay memoria libre suficiente para derivar la clave. Cierra otros programas.",
  internal: "Fallo interno de cifrado. No se ha guardado nada.",
  io: "No se pudo leer o escribir el archivo. Comprueba el espacio libre y los permisos.",
};

/** Traduce un error de Rust a un mensaje accionable. */
export function message(error: unknown): string {
  const e = error as { code?: string; detail?: string | null } | null;
  const text = (e?.code && ERRORS[e.code]) || "Ha ocurrido un error inesperado.";
  return e?.code === "invalid_input" && e.detail ? `${text}: ${e.detail}.` : text;
}
