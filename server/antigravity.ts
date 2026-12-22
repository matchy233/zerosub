import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { chmod, link, lstat, mkdir, mkdtemp, rename, rm, utimes, writeFile } from "node:fs/promises";
import { isIPv4, type Socket } from "node:net";
import { homedir, release } from "node:os";
import { join } from "node:path";
import { connect as tlsConnect, type TLSSocket } from "node:tls";
import type { ApiSummary, UsageWindow } from "../shared/model";
import { ProgressEmitter, spawnEnv, type EnvPatch, type FamilyAdapter, type Identity, type LaunchWrap, type LoginHandle, type ProxyState, type TurnEvent, type RedeemReply, type UsageRead } from "./adapter";
import { antigravityBinary } from "./binaries";
import { KEYCHAIN_ITEM_NOT_FOUND } from "./claude";
import { ANTIGRAVITY_AUTH_ENV } from "./families";
import { normalizeBaseUrl, prepareAntigravityHome, stillWanted, withHome, type ApiConfig } from "./homes";
import { detectAntigravityLimit } from "./limits";
import { readJson, readText, writeJsonAtomic } from "./json-file";
import { dataDir, isSameEntry, mainAntigravityDir, shownPath } from "./paths";
import { firstUrl, run, stripAnsi } from "./process";
import { bypassesProxy, noProxyFromEnv, NO_PROXY_KEYS, openTunnel, PROXY_KEYS, proxyFromEnv, withRequiredNoProxy, withoutDomains } from "./proxy";

const unsupported = "Isolated Antigravity accounts are supported on Linux, macOS and Windows.";
const isolates = () => process.platform === "linux" || process.platform === "darwin" || process.platform === "win32";
const signInPrompt = /please sign in|authentication required|not signed in/i;
const invalidGrant = /oauth2:\s*["']invalid_grant["']/i;
/** Where agy renews a sign-in. */
const tokenHost = "oauth2.googleapis.com";

function forcesTokenFile(env: NodeJS.ProcessEnv): boolean {
  const flag = env.AGY_CLI_FORCE_FILE_TOKEN_STORAGE?.trim().toLowerCase();
  return flag === "1" || flag === "true";
}

const overSsh = (env: NodeJS.ProcessEnv) => Boolean(env.SSH_CONNECTION || env.SSH_CLIENT || env.SSH_TTY);

/** WSL's variables reach only what's started from its shell; its kernel names itself in any case. */
const inWsl = (env: NodeJS.ProcessEnv) => Boolean(env.WSL_DISTRO_NAME || env.WSL_INTEROP) || /microsoft|wsl/i.test(release());

/**
 * Where agy keeps a sign-in: in its file when told to. Else, on Linux, in the desktop keyring, but in
 * its file over SSH, in WSL, and without a D-Bus session bus. On macOS, in one login Keychain entry
 * shared by every folder, though over SSH in its file while that Keychain is locked. On Windows, it
 * reads the file and falls back to one Credential Manager entry shared by every folder without one, but
 * uses only the file over SSH.
 */
function tokenStore(env: NodeJS.ProcessEnv): "file" | "keyring" | "keychain" | "file-then-keyring" {
  if (forcesTokenFile(env)) return "file";
  if (process.platform === "win32") return overSsh(env) ? "file" : "file-then-keyring";
  if (process.platform === "darwin") return "keychain";
  return env.DBUS_SESSION_BUS_ADDRESS && !overSsh(env) && !inWsl(env) ? "keyring" : "file";
}

/**
 * The folder agy keeps an account's sign-in and conversations in, its `--gemini_dir`: a folder added
 * as it is holds `antigravity-cli` itself, and ZeroSub's own keep it in `.gemini`, where agy did when
 * they were its `HOME`. `home === null` is the CLI login's.
 */
export async function geminiDir(home: string | null): Promise<string> {
  if (!home) return mainAntigravityDir();
  const own = await lstat(join(home, "antigravity-cli")).then((entry) => entry.isDirectory(), () => false);
  return own ? home : join(home, ".gemini");
}

async function geminiDirArgs(home: string | null): Promise<string[]> {
  return home ? [`--gemini_dir=${await geminiDir(home)}`] : [];
}

/** agy's two kinds of sign-in: the name each goes by in the desktop's store, and its file. */
const OLDER = { entry: "antigravity", file: "antigravity-oauth-token" };
const UNIFIED = { entry: "antigravity-unified", file: "antigravity-oauth-token-unified" };
/** The empty files agy marks a unified sign-in with: in `antigravity-cli`, and in `~/.gemini`. */
const FILE_MARKER = "antigravity-oauth-token-unified-session";
const DESKTOP_MARKER = "antigravity-unified-session";

/**
 * The one kind of sign-in agy uses in `dir`, keeping it in `store`. agy 1.6.2 on macOS uses the older
 * one with `AGY_UNIFIED_LOGIN` set to anything but on. Else it goes by a marker: keeping sign-ins in
 * files alone, the one in `dir`; with a desktop store, only the one in `~/.gemini`, whatever its
 * `--gemini_dir`, and for the token file it reads without an entry there too.
 */
async function signInKind(env: NodeJS.ProcessEnv, dir: string, store = tokenStore(env)): Promise<typeof OLDER> {
  if (!["", "1", "true", "on"].includes(env.AGY_UNIFIED_LOGIN?.trim().toLowerCase() ?? "")) return OLDER;
  const marker = store === "file" ? join(dir, "antigravity-cli", FILE_MARKER) : join(mainAntigravityDir(), DESKTOP_MARKER);
  return await lstat(marker).then(() => true, () => false) ? UNIFIED : OLDER;
}

/** Whether `dir` has the token file agy uses beside `store`. Throws when that can't be told. */
async function hasTokenFile(env: NodeJS.ProcessEnv, dir: string, store = tokenStore(env)): Promise<boolean> {
  const { file } = await signInKind(env, dir, store);
  return lstat(join(dir, "antigravity-cli", file)).then(() => true, (error: NodeJS.ErrnoException) => {
    if (error.code === "ENOENT") return false;
    throw error;
  });
}

/** `security`'s exit code for an entry it can't read without asking the user, as in a locked Keychain over SSH. */
const KEYCHAIN_INTERACTION_NOT_ALLOWED = 36;

/**
 * Looks up agy's Keychain entry `name`. Only with `secret` does it read what's in it, which macOS may
 * ask the user to allow; without, it finds an entry in a locked Keychain too, never asking.
 */
function findKeychainEntry(env: NodeJS.ProcessEnv, name: string, secret = false) {
  return run("/usr/bin/security", ["find-generic-password", "-s", "gemini", "-a", name, ...(secret ? ["-w"] : [])], { env, timeoutMs: 3_000 });
}

/**
 * What agy's entry `name` in the Keychain or desktop keyring holds, null when there's none, and "locked"
 * for a Keychain locked over SSH, where agy uses its token file. Throws when that can't be told.
 */
async function readStoreEntry(env: NodeJS.ProcessEnv, store: "keychain" | "keyring", name: string): Promise<{ signIn: string } | "locked" | null> {
  const keychain = store === "keychain";
  const entry = keychain ? await findKeychainEntry(env, name, true)
    : await run("secret-tool", ["lookup", "service", "gemini", "username", name], { env, timeoutMs: 3_000 });
  if (entry.code === 0) {
    const encoded = /^go-keyring-base64:(.*)$/s.exec(entry.stdout.trim())?.[1];
    return { signIn: encoded === undefined ? entry.stdout : Buffer.from(encoded, "base64").toString("utf8") };
  }
  if (keychain ? entry.code === KEYCHAIN_ITEM_NOT_FOUND : entry.code === 1 && !entry.stderr.trim()) return null;
  if (keychain && overSsh(env) && entry.code === KEYCHAIN_INTERACTION_NOT_ALLOWED) return "locked";
  throw new Error("Could not read the stored Antigravity sign-in.");
}

/** A failed lookup leaves the presence of a sign-in unknown. */
async function signInStoreIsEmpty(env: NodeJS.ProcessEnv, dir: string, isolated: boolean): Promise<boolean> {
  const store = tokenStore(env);
  if (await hasTokenFile(env, dir, store).catch(() => true)) return false;
  if (isolated || store === "file") return true;
  // ZeroSub doesn't read Windows' Credential Manager.
  if (store === "file-then-keyring") return false;
  const { entry } = await signInKind(env, dir, store);
  if (store === "keyring") return keyringLacks(env, entry);
  // Finding out whether the Keychain is locked, which decides the file agy uses, could ask for its password.
  if (overSsh(env) && await hasTokenFile(env, dir, "file").catch(() => true)) return false;
  return (await findKeychainEntry(env, entry)).code === KEYCHAIN_ITEM_NOT_FOUND;
}

/** Whether the desktop keyring has no entry `name` of agy's; false when that can't be told. */
async function keyringLacks(env: NodeJS.ProcessEnv, name: string): Promise<boolean> {
  // SearchItems reports locked entries as well, without unlocking the keyring or reading secrets.
  const result = await run("gdbus", [
    "call", "--session", "--dest", "org.freedesktop.secrets", "--object-path", "/org/freedesktop/secrets",
    "--method", "org.freedesktop.Secret.Service.SearchItems", `{'service': 'gemini', 'username': '${name}'}`,
  ], { env: { ...env, LC_ALL: "C" }, timeoutMs: 3_000 });
  // Without a session bus, or a keyring on it, agy in this environment can't keep a sign-in there either.
  // LC_ALL=C keeps gdbus's own messages untranslated.
  if (!result.timedOut && /org\.freedesktop\.DBus\.Error\.ServiceUnknown|^Error connecting:/m.test(result.stderr)) return true;
  return result.code === 0 && !result.timedOut && result.stdout.trim() === "(@ao [], @ao [])";
}

/**
 * Whether Google's token service completes a TLS handshake, through the proxy agy would use: then a
 * sign-in agy couldn't renew was refused, not cut off. Nothing is sent past the handshake.
 */
async function tokenServiceAnswers(env: NodeJS.ProcessEnv): Promise<boolean> {
  const signal = AbortSignal.timeout(5_000);
  const proxy = bypassesProxy(noProxyFromEnv(env), `https://${tokenHost}`) ? null : proxyFromEnv(env);
  let tunnel: Socket | undefined;
  let socket: TLSSocket | undefined;
  try {
    if (proxy) tunnel = await openTunnel(proxy, tokenHost, 443, signal);
    socket = tlsConnect({ host: tokenHost, port: 443, servername: tokenHost, socket: tunnel });
    socket.on("error", () => undefined);
    await once(socket, "secureConnect", { signal });
    return true;
  } catch {
    return false;
  } finally {
    socket?.destroy();
    tunnel?.destroy();
  }
}

interface GatewayAccount {
  key?: string;
  baseUrl?: string;
  proxy?: string;
}

const gatewayPath = (home: string) => join(home, "zerosub-gateway.json");

/** Whether `home` is a gateway account's: agy there signs in with the key it keeps, not Google. */
export function isGatewayHome(home: string): boolean {
  return existsSync(gatewayPath(home));
}

async function readGateway(home: string): Promise<GatewayAccount | undefined> {
  return await readJson(gatewayPath(home)) as GatewayAccount | undefined;
}

export function normalizeAntigravityGatewayUrl(input: string | null): string {
  if (!input) throw new Error("Enter the Gemini-compatible gateway's base URL.");
  const value = normalizeBaseUrl(input);
  const { protocol, hostname } = new URL(value);
  const loopback = hostname === "localhost" || hostname === "[::1]" || (isIPv4(hostname) && hostname.startsWith("127."));
  if (protocol === "http:" && !loopback) {
    throw new Error("Use https:// for a gateway outside this machine.");
  }
  return value.replace(/\/v1beta$/, "");
}

/** Only consumer OAuth establishes a match; an enterprise identity can cover several organizations. */
export function antigravityEmail(raw: string): string | null {
  try {
    const auth = JSON.parse(raw) as { auth_method?: unknown; id_token_email?: unknown } | null;
    const email = typeof auth?.id_token_email === "string" ? auth.id_token_email.trim().toLowerCase() : "";
    return auth?.auth_method === "consumer" && /^[^\s@]+@[^\s@]+$/.test(email) ? email : null;
  } catch {
    return null;
  }
}

/** `dir`: the folder agy keeps the sign-in in (see `geminiDir`). Throws when the sign-in agy uses can't be read. */
export async function signedInAntigravityEmail(env: NodeJS.ProcessEnv, dir: string): Promise<string | null> {
  if (ANTIGRAVITY_AUTH_ENV.some((key) => env[key])) return null;
  const settings = await readJson(join(dir, "antigravity-cli", "settings.json")) as { auth?: { type?: unknown }; modelProvider?: unknown } | null | undefined;
  if (settings?.modelProvider || (settings?.auth?.type && settings.auth.type !== "oauth-personal")) return null;
  const store = tokenStore(env);
  let stores = [store];
  if (store === "keychain" || store === "keyring") {
    // The entry first: a token file, from an SSH session say, may belong to a different Google account.
    const entry = await readStoreEntry(env, store, (await signInKind(env, dir, store)).entry);
    if (entry === "locked") stores = ["file"];
    else if (entry) return antigravityEmail(entry.signIn);
    // A missing entry doesn't tell whether the Keychain is locked, which decides the file agy uses.
    else if (store === "keychain" && overSsh(env)) stores = [store, "file"];
  }
  const files = new Set(await Promise.all(stores.map(async (from) => (await signInKind(env, dir, from)).file)));
  const signIns = await Promise.all([...files].map((file) => readText(join(dir, "antigravity-cli", file))));
  const emails = new Set(signIns.flatMap((signIn) => (signIn ? [antigravityEmail(signIn)] : [])));
  return emails.size === 1 ? [...emails][0]! : null;
}

/**
 * `[launcher, dir, cli, ...args]` runs `cli --gemini_dir=dir ...args` and exits with its code. Paseo
 * starts a `.cmd` through cmd.exe, so arguments arrive quoted for it.
 */
const WINDOWS_LAUNCHER = [
  "@echo off",
  'set "ZEROSUB_AGY_DIR=%~1"',
  'set "ZEROSUB_AGY_CLI=%~2"',
  "set ZEROSUB_AGY_ARGS=",
  "shift",
  "shift",
  ":collect",
  'if "%~1"=="" goto launch',
  "set ZEROSUB_AGY_ARGS=%ZEROSUB_AGY_ARGS% %1",
  "shift",
  "goto collect",
  ":launch",
  '"%ZEROSUB_AGY_CLI%" --gemini_dir="%ZEROSUB_AGY_DIR%"%ZEROSUB_AGY_ARGS%',
  "",
].join("\r\n");

/**
 * The launcher's path. Each version has a file of its own, never rewritten: cmd.exe reads a running
 * script again after each command, from where it left off.
 */
async function windowsLauncher(): Promise<string> {
  const version = createHash("sha256").update(WINDOWS_LAUNCHER).digest("hex").slice(0, 12);
  const path = join(dataDir(), `agy-gemini-dir-${version}.cmd`);
  if ((await readText(path).catch(() => undefined)) === WINDOWS_LAUNCHER) return path;
  await mkdir(dataDir(), { recursive: true });
  const temporary = join(dataDir(), `.agy-gemini-dir-${version}.${randomBytes(4).toString("hex")}.tmp`);
  try {
    await writeFile(temporary, WINDOWS_LAUNCHER);
    // Sessions opening together each write one, and Windows won't replace a launcher cmd.exe has open.
    await rename(temporary, path).catch(async (error: unknown) => {
      if ((await readText(path).catch(() => undefined)) !== WINDOWS_LAUNCHER) throw error;
    });
  } finally {
    await rm(temporary, { force: true });
  }
  return path;
}

/**
 * The models `agy models` lists (`<id>\t<name>` a line), by the ID Paseo picks them by: without the
 * thinking level agy appends, which Paseo sets apart. Undefined when it lists none in that form.
 */
function antigravityModels(output: string): string[] | undefined {
  const ids = stripAnsi(output).split(/\r?\n/)
    .flatMap((line) => /^\s*([\w.-]+)\t/.exec(line)?.[1] ?? [])
    .map((id) => id.replace(/-(?:low|medium|high|xhigh)$/, ""));
  return ids.length > 0 ? [...new Set(ids)] : undefined;
}

export function parseAntigravityUsage(output: string): UsageWindow[] {
  let body: unknown;
  try {
    body = JSON.parse(output);
  } catch {
    return [];
  }
  if (!body || typeof body !== "object" || !("response" in body) || typeof body.response !== "string") return [];
  const windows = new Map<string, UsageWindow>();
  for (const line of body.response.split("\n")) {
    const [group, period, remaining, reset] = line.trim().split("\t");
    if (!group || !/^(Weekly|Five Hour) Limit Remaining$/.test(period ?? "") || !/^\d{1,3}(?:\.\d+)?%$/.test(remaining ?? "")) continue;
    const left = Number(remaining!.slice(0, -1));
    if (left > 100) continue;
    const span = period === "Weekly Limit Remaining" ? "Weekly" : "5-hour";
    const key = group.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
    if (!key) continue;
    const id = `agy-${key}-${span.toLowerCase()}`;
    const resets = Date.parse(reset ?? "");
    windows.set(id, { id, label: `${span} · ${group}`, usedPercent: 100 - left, resetsAt: Number.isFinite(resets) ? new Date(resets).toISOString() : null });
  }
  return [...windows.values()];
}

/** Paseo's Antigravity provider wraps the native conversation ID in its persistence token. */
export function antigravityConversationId(sessionId: string): string | null {
  if (!sessionId.startsWith("plugin:")) return sessionId;
  try {
    const value = JSON.parse(sessionId.slice("plugin:".length)) as { version?: number; data?: { conversationId?: unknown; sessionId?: unknown } } | null;
    const id = value?.data?.conversationId ?? value?.data?.sessionId;
    return value?.version === 1 && typeof id === "string" ? id : null;
  } catch {
    return null;
  }
}

/** Snapshot a single conversation without sharing either login's profile. */
export async function copyAntigravityConversation(id: string, from: string | null, to: string | null): Promise<boolean> {
  if (process.platform !== "linux" || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(id)) return false;
  if ((from ?? homedir()) === (to ?? homedir())) return false;
  const directory = join(to ?? homedir(), ".gemini", "antigravity-cli", "conversations");
  const src = join(from ?? homedir(), ".gemini", "antigravity-cli", "conversations", `${id}.db`);
  const dest = join(directory, `${id}.db`);
  const source = await conversationFile(src);
  if (!source?.isFile()) return false;
  const existing = await conversationFile(dest);
  const wal = await conversationFile(src + "-wal");
  const freshness = Math.max(source.mtimeMs, wal?.mtimeMs ?? 0);
  if (existing && (!existing.isFile() || existing.mtimeMs > freshness)) return false;
  if (await conversationInUse(dest)) return false;
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const temporary = await mkdtemp(join(directory, ".zerosub-"));
  try {
    const backup = join(temporary, "conversation.db");
    const result = await run("sqlite3", ["-readonly", "-cmd", ".timeout 5000", src, `VACUUM INTO '${backup.replaceAll("'", "''")}'`], { timeoutMs: 8_000 });
    if (result.code !== 0) return false;
    await chmod(backup, 0o600);
    await utimes(backup, source.atime, new Date(Math.floor(freshness)));
    if (await conversationInUse(dest)) return false;
    if (existing) {
      const latest = await lstat(dest);
      if (latest.ino !== existing.ino || latest.mtimeMs !== existing.mtimeMs) return false;
      await rename(backup, dest);
    } else {
      await link(backup, dest);
    }
    return true;
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}

async function conversationFile(path: string) {
  try {
    return await lstat(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

async function conversationInUse(path: string): Promise<boolean> {
  for (const suffix of ["-wal", "-shm", "-journal"]) {
    if (await conversationFile(path + suffix)) return true;
  }
  return false;
}

export class AntigravityAdapter implements FamilyAdapter {
  readonly family = "antigravity" as const;
  readonly portable = true;
  readonly usageSpacingMs = 5 * 60_000;

  async env(home: string | null): Promise<EnvPatch> {
    if (!home) return {};
    if (!isolates()) throw new Error(unsupported);
    // The sign-in stays in a file in the account's folder (see `launchWrap`), never in the desktop
    // keyring or macOS Keychain, where it would be the CLI login's too.
    const env: Record<string, string> = { AGY_CLI_FORCE_FILE_TOKEN_STORAGE: "1", ...Object.fromEntries(ANTIGRAVITY_AUTH_ENV.map((key) => [key, ""])) };
    const gateway = await readGateway(home);
    if (!gateway?.key || !gateway.baseUrl) return env;
    env.AGY_LLM_GATEWAY_URL = gateway.baseUrl;
    env.AGY_LLM_GATEWAY_API_KEY = gateway.key;
    env.AGY_LLM_GATEWAY_WIRE_PROTOCOL = "genai";
    const { hostname, protocol } = new URL(gateway.baseUrl);
    if (gateway.proxy || protocol === "http:") {
      const inherited = noProxyFromEnv(spawnEnv({}, this.family));
      const noProxy = protocol === "http:"
        ? withRequiredNoProxy(inherited, [hostname.replace(/^\[|\]$/g, "")])
        : withRequiredNoProxy(withoutDomains(inherited, [hostname]));
      if (gateway.proxy) for (const key of PROXY_KEYS) env[key] = gateway.proxy;
      for (const key of NO_PROXY_KEYS) env[key] = noProxy;
    }
    return env;
  }

  /**
   * agy has no variable for its folder, only `--gemini_dir`, which goes before the subcommand Paseo
   * passes (`agy acp`). Its sessions' `HOME` stays the user's, for the tools they run.
   */
  async launchWrap(home: string): Promise<LaunchWrap> {
    if (process.platform === "win32") return [await windowsLauncher(), await geminiDir(home)];
    if (!isolates()) throw new Error(unsupported);
    return ["/bin/sh", "-c", 'dir=$1; shift; cli=$1; shift; exec "$cli" --gemini_dir="$dir" "$@"', "zerosub-agy", await geminiDir(home)];
  }

  async api(home: string | null): Promise<ApiSummary | null> {
    const gateway = home ? await readGateway(home) : undefined;
    if (!gateway?.key || !gateway.baseUrl) return null;
    return { baseUrl: gateway.baseUrl, keyHint: gateway.key.length >= 12 ? gateway.key.slice(-4) : "" };
  }

  async setApi(home: string | null, config: ApiConfig, wanted?: () => Promise<boolean>): Promise<void> {
    if (!isolates()) throw new Error(unsupported);
    if (!home) throw new Error("Add a separate Antigravity account to use a gateway.");
    if (config.keyKind !== "api_key") throw new Error("Enter a gateway API key.");
    const baseUrl = normalizeAntigravityGatewayUrl(config.baseUrl);
    await withHome(home, async () => {
      await stillWanted(wanted);
      const previous = await readGateway(home);
      const key = config.key ?? previous?.key;
      if (!key) throw new Error("Enter the gateway API key.");
      if (!config.key && previous?.baseUrl !== baseUrl) throw new Error("Enter the key again to use it with a different base URL.");
      await writeJsonAtomic(gatewayPath(home), { ...previous, key, baseUrl });
    });
  }

  async proxyState(home: string | null): Promise<ProxyState> {
    const gateway = home ? await readGateway(home) : undefined;
    return {
      own: gateway?.proxy ?? null, file: null, inherited: null,
      blocked: gateway?.key ? null : "Set a proxy on an Antigravity gateway account.",
    };
  }

  async setProxy(home: string | null, proxy: string | null, wanted?: () => Promise<boolean>): Promise<void> {
    if (!isolates()) throw new Error(unsupported);
    if (!home) throw new Error("Set a proxy on an Antigravity gateway account.");
    await withHome(home, async () => {
      await stillWanted(wanted);
      const gateway = await readGateway(home);
      if (!gateway?.key) throw new Error("Set a proxy on an Antigravity gateway account.");
      await writeJsonAtomic(gatewayPath(home), { ...gateway, proxy: proxy ?? undefined });
    });
  }

  async available(): Promise<{ ok: boolean; detail: string | null }> {
    if (!isolates()) return { ok: false, detail: unsupported };
    const command = await antigravityBinary();
    const result = await run(command, ["acp", "--help"], { timeoutMs: 10_000 }).catch(() => null);
    const ok = result?.code === 0 && /--login\b/.test(`${result.stdout}\n${result.stderr}`);
    return { ok, detail: ok ? null : "Install an agy version with ACP terminal sign-in (1.5 or later)." };
  }

  async prepareHome(home: string, wanted?: () => Promise<boolean>): Promise<void> {
    if (!isolates()) throw new Error(unsupported);
    const dir = await geminiDir(home);
    await prepareAntigravityHome(home, dir, false, wanted);
  }

  async identity(home: string | null): Promise<Identity> {
    const command = await antigravityBinary();
    const env = spawnEnv(await this.env(home), this.family);
    const dir = await geminiDir(home);
    const result = await run(command, [...await geminiDirArgs(home), "models"], { env, timeoutMs: 20_000 });
    if (result.code !== 0 || result.timedOut) {
      // agy prints the same sign-in prompt when it can't renew a stored token offline as when Google
      // refuses it, so with one stored the prompt counts only while Google's token service answers.
      const output = stripAnsi(`${result.stdout}\n${result.stderr}`);
      if (result.timedOut || result.code === null || (!invalidGrant.test(output) && !(signInPrompt.test(output) &&
          (await signInStoreIsEmpty(env, dir, home !== null) || await tokenServiceAnswers(env))))) {
        throw new Error("Antigravity could not check the sign-in.");
      }
    }
    const email = result.code === 0 ? await signedInAntigravityEmail(env, dir).catch(() => null) : null;
    // A gateway's models are its own, named as it likes: only a Google plan's are kept.
    const models = result.code === 0 && !env.AGY_LLM_GATEWAY_URL ? antigravityModels(result.stdout) : undefined;
    return { signedIn: result.code === 0, email, plan: null, organization: null, identity: email && `antigravity|${email}`, models };
  }

  async usage(home: string | null): Promise<UsageRead> {
    if (home && (await readGateway(home))?.key) {
      return { fetchedAt: new Date().toISOString(), windows: [], cached: false, resets: null, error: "The Antigravity gateway manages usage." };
    }
    const env = spawnEnv(await this.env(home), this.family);
    // Without a sign-in, `/usage` starts Google's (opening a browser on a desktop) and waits for it.
    if (home && !(await hasTokenFile(env, await geminiDir(home)).catch(() => false))) {
      return { fetchedAt: new Date().toISOString(), windows: [], cached: false, resets: null, error: "Sign in to this Antigravity account to read its usage." };
    }
    const command = await antigravityBinary();
    const result = await run(command, [...await geminiDirArgs(home), "-p", "/usage", "--output-format", "json"], {
      env, timeoutMs: 20_000,
    });
    const windows = result.code === 0 ? parseAntigravityUsage(result.stdout) : [];
    return {
      fetchedAt: new Date().toISOString(), windows, cached: false, resets: null,
      error: windows.length ? null : "Antigravity did not report usage. Check /usage inside agy.",
    };
  }

  async login(home: string | null): Promise<LoginHandle> {
    const command = await antigravityBinary();
    return new AntigravityLogin(command, spawnEnv(await this.env(home), this.family), await geminiDirArgs(home));
  }

  async logout(home: string): Promise<void> {
    const cli = join(await geminiDir(home), "antigravity-cli");
    // The account's folder may have come to link there since it was added.
    if (await isSameEntry(cli, join(mainAntigravityDir(), "antigravity-cli"))) throw new Error(`${shownPath(home)} leads to the CLI login's sign-in, which ZeroSub doesn't remove.`);
    // The marker last: without it, agy would sign in with an older file still there.
    for (const name of [UNIFIED.file, OLDER.file, FILE_MARKER]) await rm(join(cli, name), { force: true });
  }

  async redeemReset(): Promise<RedeemReply> {
    return { outcome: "none", message: "Antigravity has no banked resets in ZeroSub.", left: null };
  }

  detectLimit(event: TurnEvent) { return detectAntigravityLimit(event); }
  detectSignOut(): null { return null; }
}

export class AntigravityLogin extends ProgressEmitter implements LoginHandle {
  readonly finished: Promise<{ ok: boolean; message: string | null }>;
  private readonly child;
  private ended = false;
  private submitted = false;

  /** `globalArgs` go before the subcommand: `--gemini_dir` for an added account. */
  constructor(command: string, env: NodeJS.ProcessEnv, globalArgs: readonly string[] = []) {
    super();
    this.child = spawn(command, [...globalArgs, "acp", "--login", "--disable-telemetry"], { env, stdio: ["pipe", "pipe", "pipe"] });
    let output = "";
    const read = (chunk: string) => {
      output = (output + chunk).slice(-8192);
      const codeUrl = firstUrl(stripAnsi(output), /^https:\/\/accounts\.google\.com\//);
      if (codeUrl && codeUrl !== this.progress.codeUrl) this.update({ step: "waiting", codeUrl });
    };
    this.child.stdout.setEncoding("utf8").on("data", read);
    this.child.stderr.setEncoding("utf8").on("data", read);
    this.child.stdin.on("error", () => undefined);
    this.finished = new Promise((resolve) => {
      this.child.once("error", () => resolve({ ok: false, message: "Could not start Antigravity sign-in." }));
      this.child.once("close", (code) => {
        this.ended = true;
        resolve({ ok: code === 0, message: code === 0 ? null : "Antigravity sign-in did not finish. Start again for a fresh link." });
      });
    });
  }

  async submitCode(code: string): Promise<void> {
    if (this.ended || this.submitted || !this.progress.codeUrl) throw new Error("Start Antigravity sign-in again for a fresh link.");
    if (!code.trim() || /[\r\n]/.test(code)) throw new Error("Paste a single authorization code or redirect URL.");
    this.submitted = true;
    this.child.stdin.end(`${code.trim()}\n`);
  }

  cancel(): void {
    if (this.ended) return;
    this.child.kill("SIGTERM");
    setTimeout(() => {
      if (!this.ended) this.child.kill("SIGKILL");
    }, 3_000).unref();
  }
}
