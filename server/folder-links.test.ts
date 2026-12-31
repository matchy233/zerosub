import { mkdir, mkdtemp, readdir, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { prepareCodexHome, shareClaudeSessions } from "./homes";

// Stands in for Windows without Developer Mode or admin rights, which refuses directory symlinks.
vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...actual,
    symlink: vi.fn(async (target: string, path: string, type?: string) => {
      if (type === "dir") throw Object.assign(new Error("EPERM: operation not permitted, symlink"), { code: "EPERM" });
      return actual.symlink(target, path, type as Parameters<typeof actual.symlink>[2]);
    }),
  };
});

describe.skipIf(process.platform !== "win32")("folder links where Windows refuses directory symlinks", () => {
  let root: string;

  beforeEach(async () => {
    root = await realpath(await mkdtemp(join(tmpdir(), "zerosub-folder-links-")));
    vi.stubEnv("PASEO_HOME", root);
  });

  afterEach(async () => {
    vi.unstubAllEnvs();
    await rm(root, { recursive: true, force: true, maxRetries: 5 });
  });

  it("shares a folder of main's through a junction instead", async () => {
    const main = join(root, "codex-main");
    vi.stubEnv("CODEX_HOME", main);
    await mkdir(join(main, "sessions", "2026"), { recursive: true });
    await writeFile(join(main, "sessions", "2026", "rollout.jsonl"), "{}");
    const home = join(root, "zerosub", "homes", "codex-x");

    await prepareCodexHome(home, true);

    expect(await readdir(join(home, "sessions", "2026"))).toEqual(["rollout.jsonl"]);
  });

  it("shares a home's sessions through a junction instead", async () => {
    const main = join(root, "claude-main");
    vi.stubEnv("CLAUDE_CONFIG_DIR", main);
    await mkdir(join(main, "sessions"), { recursive: true });
    await writeFile(join(main, "sessions", "1.json"), "{}");
    const home = join(root, "zerosub", "homes", "claude-x");

    await shareClaudeSessions(home, true);

    expect(await readdir(join(home, "sessions"))).toEqual(["1.json"]);
  });
});
