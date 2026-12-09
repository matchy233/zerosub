import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { FamilyAdapter } from "./adapter";
import { ClaudeAdapter } from "./claude";
import type { FamilyResolver } from "./families";
import type { Reopener } from "./reopen";
import { Service } from "./service";
import { MAIN_ACCOUNT_ID, StateStore, type StoredState } from "./state";
import { absentPi } from "./fakes.test-support";

const MAIN = MAIN_ACCOUNT_ID.claude;
const HOUR = 60 * 60_000;
const UPKEEP_MS = 30_000;
const START = Date.parse("2026-12-01T00:00:00Z");

const BODY = {
  five_hour: { utilization: 12, resets_at: "2026-12-01T05:00:00Z" },
  seven_day: { utilization: 40, resets_at: "2026-12-05T00:00:00Z" },
};

let root: string;
let saved: Record<string, string | undefined>;
const ENV = ["PASEO_HOME", "ZEROSUB_LAUNCHER_DIR", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"];

// Never the real `security`: a test home has no Keychain entry, so its token is read from its own file.
vi.mock("./process", async (original) => {
  const actual = await original<typeof import("./process")>();
  return {
    ...actual,
    run: (...args: Parameters<typeof actual.run>) =>
      args[0].endsWith("security") ? Promise.resolve({ code: 44, stdout: "", stderr: "", timedOut: false }) : actual.run(...args),
  };
});

beforeEach(async () => {
  saved = Object.fromEntries(ENV.map((key) => [key, process.env[key]]));
  for (const key of ENV) delete process.env[key];
  root = await mkdtemp(join(tmpdir(), "zerosub-polling-"));
  process.env.PASEO_HOME = root;
  process.env.ZEROSUB_LAUNCHER_DIR = join(root, "launchers");
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(START);
});

afterEach(async () => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  for (const [key, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  await rm(root, { recursive: true, force: true, maxRetries: 5 });
});

type Answer = { status: 200 } | { status: 429; retryAfter?: string };

/** Asks come from Anthropic's usage endpoint only; nothing real is called. */
function stubAnthropic(answer: () => Answer) {
  const asked: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: { headers: Record<string, string> }) => {
      const reply = answer();
      if (!String(url).includes("/api/oauth/usage")) return new Response("{}", { status: 404 });
      asked.push(init.headers.Authorization!.replace("Bearer ", ""));
      if (reply.status === 200) return Response.json(BODY);
      return new Response("{}", { status: 429, headers: reply.retryAfter === undefined ? {} : { "retry-after": reply.retryAfter } });
    }),
  );
  return asked;
}

async function claudeHome(name: string): Promise<string> {
  const home = join(root, name);
  await mkdir(home, { recursive: true });
  await writeFile(
    join(home, ".credentials.json"),
    JSON.stringify({ claudeAiOauth: { accessToken: `token-${name}`, expiresAt: START + 24 * HOUR, scopes: ["user:profile"] } }),
  );
  return home;
}

/** The real Claude adapter's usage read, with the parts that would start `claude` stood in for. */
function claudeAdapter(): FamilyAdapter {
  return Object.assign(Object.create(new ClaudeAdapter()) as FamilyAdapter, {
    available: async () => ({ ok: true, detail: null }),
    prepareHome: async () => undefined,
    identity: async () => null,
  });
}

function codexStandIn(): FamilyAdapter {
  return {
    family: "codex",
    usageSpacingMs: 60_000,
    available: async () => ({ ok: false, detail: null }),
    prepareHome: async () => undefined,
    identity: async () => null,
  } as unknown as FamilyAdapter;
}

interface Setup {
  /** Names of the managed accounts besides the CLI login ("main"); the first one added is not the default. */
  managed?: string[];
}

async function setUp({ managed = [] }: Setup = {}) {
  const store = new StateStore(join(root, "state.json"));
  const mainHome = await claudeHome("main");
  const accounts: Array<Record<string, unknown>> = [
    { id: MAIN, family: "claude", label: "main", kind: "main", home: mainHome, createdAt: "2026-09-23T00:00:00.000Z" },
  ];
  for (const name of managed) {
    accounts.push({ id: name, family: "claude", label: name, kind: "managed", home: await claudeHome(name), createdAt: "2026-09-23T00:00:00.000Z" });
  }
  const state: Partial<StoredState> = {
    accounts: accounts as never,
    defaults: { claude: MAIN, codex: null, pi: null },
    sessions: { "agent-1": { accountId: MAIN, family: "claude", openedAt: "2026-09-23T07:00:00.000Z" } },
  };
  await store.update((draft) => Object.assign(draft, state));
  const paseo = {
    config: { get: async () => ({ config: { providers: {} } }) },
    agents: {
      list: async () => ({ entries: [], pageInfo: { hasMore: false, nextCursor: null } }),
      ref: () => ({
        refresh: async () => null,
        send: async () => undefined,
        timeline: { append: async () => undefined, refetch: async () => ({ entries: [] }) },
      }),
    },
  };
  const service = new Service(
    { claude: claudeAdapter(), codex: codexStandIn(), pi: absentPi() },
    store,
    { resolve: async () => ({ claude: "claude" as const }) } as unknown as FamilyResolver,
    { locate: async () => null } as unknown as Reopener,
  );
  return { service, context: { paseo } as never };
}

type Probe = { service: Service; context: never };

/**
 * Runs the service for `duration` of virtual time, one upkeep pass every 30 s, and lets each pass's
 * background reads finish. `agentTurnEveryMs` ends a turn of the agent on the main account that often.
 */
async function run(probe: Probe, duration: number, options: { agentTurnEveryMs?: number; from?: number } = {}) {
  const from = START + (options.from ?? 0);
  const inner = probe.service as unknown as { tick(): Promise<void>; usageInFlight: Map<string, Promise<void>> };
  const turnEvery = options.agentTurnEveryMs;
  for (let at = 0; at < duration; at += UPKEEP_MS) {
    vi.setSystemTime(from + at);
    if (turnEvery !== undefined && at % turnEvery === 0) {
      await probe.service.onTurnStarted({ id: "agent-1", provider: "claude" }, probe.context);
      await probe.service.onTurnEnded(
        { agent: { id: "agent-1", provider: "claude" }, turnId: "t", outcome: { kind: "completed" }, timeline: [] } as never,
        probe.context,
      );
    }
    await inner.tick();
    await Promise.all(inner.usageInFlight.values());
  }
}

/** Requests the hour-long run sent, per account. */
const perAccount = (asked: string[]) => Object.fromEntries([...new Set(asked)].sort().map((token) => [token, asked.filter((t) => t === token).length]));

describe("requests to the Claude usage endpoint in an hour", () => {
  it("an idle default account is read every few minutes", async () => {
    const asked = stubAnthropic(() => ({ status: 200 }));
    await run(await setUp(), HOUR);
    expect(perAccount(asked)).toEqual({ "token-main": expect.any(Number) });
    expect(asked.length).toBeLessThanOrEqual(11);
  });

  it("an account whose agent keeps taking turns is read no more than every 5 minutes", async () => {
    const asked = stubAnthropic(() => ({ status: 200 }));
    await run(await setUp(), HOUR, { agentTurnEveryMs: 2 * 60_000 });
    expect(asked.length).toBeLessThanOrEqual(13);
    expect(asked.length).toBeGreaterThanOrEqual(10);
  });

  it("accounts nobody is using are read rarely", async () => {
    const asked = stubAnthropic(() => ({ status: 200 }));
    await run(await setUp({ managed: ["b", "c"] }), HOUR, { agentTurnEveryMs: 2 * 60_000 });
    const counts = perAccount(asked);
    expect(counts["token-b"]).toBeLessThanOrEqual(3);
    expect(counts["token-c"]).toBeLessThanOrEqual(3);
  });

  it("an idle account that Anthropic keeps answering 429 is asked less and less", async () => {
    const asked = stubAnthropic(() => ({ status: 429 }));
    await run(await setUp(), HOUR);
    expect(asked.length).toBeLessThanOrEqual(6);
  });

  it("a busy account that Anthropic keeps answering 429 is asked less and less", async () => {
    const asked = stubAnthropic(() => ({ status: 429 }));
    await run(await setUp(), HOUR, { agentTurnEveryMs: 2 * 60_000 });
    expect(asked.length).toBeLessThanOrEqual(6);
  });

  it("a 429 that says to retry after 0 seconds is not taken as leave to ask again at once", async () => {
    const asked = stubAnthropic(() => ({ status: 429, retryAfter: "0" }));
    await run(await setUp(), HOUR, { agentTurnEveryMs: 2 * 60_000 });
    expect(asked.length).toBeLessThanOrEqual(6);
  });

  it("every account is backed off on its own", async () => {
    const asked = stubAnthropic(() => ({ status: 429 }));
    await run(await setUp({ managed: ["b", "c"] }), HOUR, { agentTurnEveryMs: 2 * 60_000 });
    for (const count of Object.values(perAccount(asked))) expect(count).toBeLessThanOrEqual(6);
  });

  it("lets even a forced refresh wait 2 minutes after the first 429, and 4 after the second", async () => {
    const asked = stubAnthropic(() => ({ status: 429 }));
    const { service } = await setUp();
    const refreshAt = async (seconds: number) => {
      vi.setSystemTime(START + seconds * 1_000);
      await service.refreshUsage(MAIN, true);
    };
    await refreshAt(0);
    await refreshAt(100);
    expect(asked).toHaveLength(1);
    await refreshAt(121);
    expect(asked).toHaveLength(2);
    await refreshAt(121 + 200);
    expect(asked).toHaveLength(2);
    await refreshAt(121 + 241);
    expect(asked).toHaveLength(3);
  });

  it("goes back to the normal pace once Anthropic answers again", async () => {
    let limited = true;
    const asked = stubAnthropic(() => (limited ? { status: 429 } : { status: 200 }));
    const probe = await setUp();
    await run(probe, 30 * 60_000);
    limited = false;
    const before = asked.length;
    await run(probe, 40 * 60_000, { from: 30 * 60_000, agentTurnEveryMs: 2 * 60_000 });
    expect(asked.length - before).toBeGreaterThanOrEqual(1);
  });
});
