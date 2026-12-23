import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { antigravityBinary, cursorBinary, grokBinary, museRouted, providerCommand } from "./binaries";

const readStats = { count: 0, failNext: false };

vi.mock("./json-file", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./json-file")>();
  return {
    ...actual,
    readJson: async (path: string) => {
      readStats.count += 1;
      if (readStats.failNext) {
        readStats.failNext = false;
        throw new Error("transient read failure");
      }
      await new Promise((resolve) => setTimeout(resolve, 15));
      return actual.readJson(path);
    },
  };
});

describe("paseo config reads", () => {
  let home: string;
  let previousHome: string | undefined;

  beforeEach(async () => {
    readStats.count = 0;
    readStats.failNext = false;
    previousHome = process.env.PASEO_HOME;
    home = await mkdtemp(join(tmpdir(), "zerosub-binaries-"));
    process.env.PASEO_HOME = home;
    await mkdir(home, { recursive: true });
    await writeFile(
      join(home, "config.json"),
      JSON.stringify({
        agents: {
          providers: {
            claude: { command: ["/opt/claude", "--flag"] },
            antigravity: { command: ["/opt/agy", "acp"] },
            grok: { extends: "acp", command: ["/opt/grok", "agent", "stdio"] },
            cursor: { extends: "acp", command: ["/opt/cursor-agent", "acp"] },
          },
        },
      }),
    );
  });

  afterEach(async () => {
    if (previousHome === undefined) delete process.env.PASEO_HOME;
    else process.env.PASEO_HOME = previousHome;
    await rm(home, { recursive: true, force: true });
  });

  it("shares one in-flight config.json read across concurrent binary lookups", async () => {
    const [claude, agy, grok, cursor, muse] = await Promise.all([
      providerCommand("claude"),
      antigravityBinary(),
      grokBinary(),
      cursorBinary(),
      museRouted(),
    ]);

    expect(claude).toEqual({ command: "/opt/claude", prefix: ["--flag"] });
    expect(agy).toBe("/opt/agy");
    expect(grok).toBe("/opt/grok");
    expect(cursor).toBe("/opt/cursor-agent");
    expect(muse).toBe(true);
    expect(readStats.count).toBe(1);
  });

  it("reads updated config.json on sequential calls and retries after a failed read", async () => {
    readStats.failNext = true;
    expect(await antigravityBinary()).toBe("agy");
    expect(await antigravityBinary()).toBe("/opt/agy");

    await writeFile(
      join(home, "config.json"),
      JSON.stringify({
        agents: {
          providers: {
            antigravity: { command: ["/new/agy", "acp"] },
            muse: { enabled: false },
          },
        },
      }),
    );
    expect(await antigravityBinary()).toBe("/new/agy");
    expect(await museRouted()).toBe(false);
    expect(readStats.count).toBe(4);

    expect(await providerCommand("claude")).toEqual({ command: "claude", prefix: [] });
    const otherHome = await mkdtemp(join(tmpdir(), "zerosub-binaries-other-"));
    try {
      await writeFile(
        join(otherHome, "config.json"),
        JSON.stringify({ agents: { providers: { claude: { command: ["/other/claude"] } } } }),
      );
      process.env.PASEO_HOME = otherHome;
      expect(await providerCommand("claude")).toEqual({ command: "/other/claude", prefix: [] });
    } finally {
      await rm(otherHome, { recursive: true, force: true });
    }
  });
});
