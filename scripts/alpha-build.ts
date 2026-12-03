import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFile,
  chmod,
  copyFile,
  lstat,
  mkdir,
  open,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import nodePath from "node:path";

import { authorize, encryptFile, execute, install, requireValue } from "./transport.ts";

const sourceRepository = "syntropika/swarmie";
const mib = 1024 * 1024;
const maximum = { cli: 512 * mib, log: 32 * mib, desktop: 3 * 1024 * mib };
const platformTargets = new Map([
  ["linux-x64", { system: "linux", arch: "x64", desktop: true }],
  ["linux-arm64", { system: "linux", arch: "arm64", desktop: false }],
  ["win-x64", { system: "win32", arch: "x64", desktop: true }],
  ["win-arm64", { system: "win32", arch: "arm64", desktop: false }],
  ["osx-x64", { system: "darwin", arch: "x64", desktop: true }],
  ["osx-arm64", { system: "darwin", arch: "arm64", desktop: true }],
] as const);

function environment(name: string): string {
  const value = process.env[name];
  requireValue(value !== undefined && value.length > 0, `Missing ${name}.`);
  return value;
}

function request() {
  const version = environment("RELEASE_VERSION");
  requireValue(
    /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)-alpha\.[1-9][0-9]*$/u.test(version),
    "Invalid alpha release version.",
  );
  authorize();
  const targetName = environment("BUILD_TARGET");
  const target = Array.from(platformTargets.entries()).find(([name]) => name === targetName)?.[1];
  requireValue(
    target !== undefined && process.platform === target.system && process.arch === target.arch,
    "The runner does not match the requested alpha target.",
  );
  const runnerRevision = environment("GITHUB_SHA");
  const runId = environment("GITHUB_RUN_ID");
  const attempt = environment("GITHUB_RUN_ATTEMPT");
  requireValue(
    /^[0-9a-f]{40}$/u.test(runnerRevision) && /^[1-9][0-9]*$/u.test(runId) && attempt === "1",
    "Invalid alpha execution identity.",
  );
  return {
    version,
    target,
    targetName,
    sourceSha: environment("SOURCE_SHA"),
    requestId: environment("REQUEST_ID"),
    runnerRevision,
    runId,
    attempt,
    recipient: environment("RECIPIENT"),
  };
}

function stateDirectory(): string {
  const { runId, attempt } = request();
  const temporary = environment("RUNNER_TEMP");
  requireValue(nodePath.isAbsolute(temporary), "The runner needs an absolute temporary directory.");
  return nodePath.join(temporary, `alpha-build-${runId}-${attempt}`);
}

async function github(method: "GET" | "DELETE", endpoint: string): Promise<Response> {
  const result = await fetch(`https://api.github.com/${endpoint}`, {
    method,
    headers: {
      authorization: `Bearer ${environment("SWARMIE_SOURCE_TOKEN")}`,
      accept: "application/vnd.github+json",
      "x-github-api-version": "2026-03-10",
    },
    redirect: "error",
    signal: AbortSignal.timeout(30_000),
  });
  requireValue(result.ok, "The read-only source operation failed.");
  return result;
}

async function verifySourceBranch(): Promise<void> {
  const { sourceSha } = request();
  const response = await github("GET", `repos/${sourceRepository}/branches/develop`);
  const result: unknown = await response.json();
  requireValue(
    typeof result === "object" &&
      result !== null &&
      "commit" in result &&
      typeof result.commit === "object" &&
      result.commit !== null &&
      "sha" in result.commit &&
      result.commit.sha === sourceSha,
    "The requested commit is not the current private develop revision.",
  );
}

function sourceDirectory(): string {
  return nodePath.join(environment("GITHUB_WORKSPACE"), "source");
}

function cliOutput(root: string, system: string): string {
  const name = system === "win32" ? "swarmie.exe" : "swarmie";
  return nodePath.join(root, "target", "release", name);
}

function toolPin(value: unknown): string {
  requireValue(
    typeof value === "string" && /^[0-9]+\.[0-9]+\.[0-9]+$/u.test(value),
    "The source contains an invalid tool version.",
  );
  return value;
}

async function configure(): Promise<void> {
  const root = sourceDirectory();
  const { sourceSha } = request();
  requireValue(
    execute(["git", "-C", root, "rev-parse", "HEAD"]).toString().trim() === sourceSha,
    "The checked out source does not match the request.",
  );
  const configuration: unknown = Bun.TOML.parse(await readFile(nodePath.join(root, "mise.toml"), "utf8"));
  requireValue(
    typeof configuration === "object" &&
      configuration !== null &&
      "tools" in configuration &&
      typeof configuration.tools === "object" &&
      configuration.tools !== null,
    "The source has no tool pins.",
  );
  const versions = configuration.tools as Record<string, unknown>;
  const entries = [
    ["rust", toolPin(versions.rust)],
    ["just", toolPin(versions.just)],
    ["bun", toolPin(versions.bun)],
    ["node", toolPin(versions.node)],
    ["wasm_bindgen", toolPin(versions["cargo:wasm-bindgen-cli"])],
  ];
  await appendFile(
    environment("GITHUB_OUTPUT"),
    entries.map(([name, version]) => `${name}=${version}\n`).join(""),
  );
}

async function command(
  executable: string,
  args: string[],
  root: string,
  log: Awaited<ReturnType<typeof open>>,
): Promise<void> {
  const status = await new Promise<number | null>((resolve, reject) => {
    const child = spawn(executable, args, {
      cwd: root,
      stdio: ["ignore", log.fd, log.fd],
      windowsHide: true,
    });
    child.once("error", reject);
    child.once("close", resolve);
  });
  requireValue(status === 0, "The private-source build command failed.");
}

function tarExecutable(): string {
  return process.platform === "win32"
    ? nodePath.join(environment("SystemRoot"), "System32", "tar.exe")
    : "tar";
}

async function copyArchiveInput(source: string, destination: string): Promise<void> {
  const metadata = await lstat(source);
  if (metadata.isDirectory()) {
    await mkdir(destination, { recursive: true });
    for (const entry of await readdir(source)) {
      requireValue(!/[\\:\x00-\x1f]/u.test(entry), "Invalid Desktop archive entry.");
      await copyArchiveInput(nodePath.join(source, entry), nodePath.join(destination, entry));
    }
  } else {
    requireValue(metadata.isFile(), "Unsupported Desktop archive entry.");
    await mkdir(nodePath.dirname(destination), { recursive: true });
    // Cargo can hard-link release outputs to target/deps. Archive independent files.
    await copyFile(source, destination);
    await chmod(destination, metadata.mode & 0o777);
  }
}

async function packageDesktop(
  root: string,
  output: string,
  log: Awaited<ReturnType<typeof open>>,
): Promise<void> {
  const files = [
    "target/release/swarmie-desktop-build.json",
    "apps/desktop-client/dist",
    "target/orb-authoring",
  ];
  if (process.platform === "win32") {
    files.push("target/release/swarmie-desktop.exe", "target/release/swarmie.dll");
  } else {
    files.push("target/release/swarmie-desktop");
  }
  const staging = nodePath.join(nodePath.dirname(output), "desktop");
  await mkdir(staging, { mode: 0o700 });
  for (const file of files) {
    await copyArchiveInput(nodePath.join(root, file), nodePath.join(staging, file));
  }
  await command(tarExecutable(), ["-czf", output, "-C", staging, ...files], root, log);
  await rm(staging, { recursive: true });
}

async function measure(path: string, maximumBytes: number): Promise<{ sha256: string; size: number }> {
  const metadata = await lstat(path);
  requireValue(
    metadata.isFile() && metadata.size > 0 && metadata.size <= maximumBytes,
    "The alpha output is not a regular file of the expected size.",
  );
  const hash = createHash("sha256");
  let size = 0;
  for await (const chunk of Bun.file(path).stream()) {
    size += chunk.length;
    requireValue(size <= maximumBytes, "The alpha output exceeded its size limit.");
    hash.update(chunk);
  }
  requireValue(size === metadata.size, "The alpha output changed while being measured.");
  return { sha256: hash.digest("hex"), size };
}

async function build(): Promise<void> {
  const { version, target, sourceSha } = request();
  const state = stateDirectory();
  const root = sourceDirectory();
  const rust = toolPin(environment("RUST_VERSION"));
  const tests = ["--", "cargo", `+${rust}`, "test", "--locked", "--release"];
  const log = await open(nodePath.join(state, "build.log"), "wx", 0o600);
  try {
    await log.appendFile("Run native CLI tests.\n");
    await command(
      "just",
      ["rust-xtask", "cli", "profile", "alpha", ...tests, "-p", "swarmie-cli", "--lib", "--bin", "swarmie"],
      root,
      log,
    );
    if (target.desktop) {
      await log.appendFile("Run native Desktop runtime tests.\n");
      await command(
        "just",
        ["rust-xtask", "desktop", "profile", "alpha", ...tests, "-p", "swarmie-desktop-runtime", "--lib"],
        root,
        log,
      );
    }
    await log.appendFile("Build release artifacts.\n");
    await command("just", ["cli-release-build", version, "alpha", sourceSha], root, log);
    requireValue(
      execute([cliOutput(root, target.system), "--version"]).toString().trim() === `swarmie ${version}`,
      "The native CLI reported a different version.",
    );
    if (target.desktop) {
      await command("bun", ["install", "--frozen-lockfile"], root, log);
      await command("just", ["rust-xtask", "desktop", "prepare", `v${version}`], root, log);
      await command(
        "just",
        ["rust-xtask", "desktop", "profile", "alpha", "--", "just", "rust-xtask", "desktop", "build"],
        root,
        log,
      );
      await packageDesktop(root, nodePath.join(state, "desktop.tar.gz"), log);
    }
  } catch (error) {
    if (error instanceof Error) {
      await log.appendFile(`\n${error.message}\n`);
    }
    throw error;
  } finally {
    await log.close();
  }
}

async function seal(success: boolean): Promise<void> {
  const {
    version,
    target,
    targetName,
    sourceSha,
    requestId,
    runnerRevision,
    runId,
    attempt,
    recipient,
  } = request();
  const state = stateDirectory();
  const tools = nodePath.join(state, "tools");
  const logs = nodePath.join(state, "build.log");
  const inputs = [
    { field: "log", path: logs, name: "build.log.age", maximumBytes: maximum.log },
  ];
  if (success) {
    inputs.push({
      field: "cli",
      path: cliOutput(sourceDirectory(), target.system),
      name: "cli.age",
      maximumBytes: maximum.cli,
    });
    if (target.desktop) {
      inputs.push({
        field: "desktop",
        path: nodePath.join(state, "desktop.tar.gz"),
        name: "desktop.age",
        maximumBytes: maximum.desktop,
      });
    }
  }
  const files = Object.fromEntries(
    await Promise.all(
      inputs.map(async ({ field, path, maximumBytes }) => [field, await measure(path, maximumBytes)]),
    ),
  );
  const manifest = nodePath.join(state, success ? "manifest.json" : "failure-manifest.json");
  await writeFile(
    manifest,
    JSON.stringify({
      schema: 1,
      request_id: requestId,
      source_sha: sourceSha,
      runner_revision: runnerRevision,
      run_id: runId,
      run_attempt: attempt,
      target: targetName,
      version,
      files,
    }),
    { flag: "wx", mode: 0o600 },
  );
  const output = nodePath.join(state, success ? "ciphertext" : "failure-ciphertext");
  await mkdir(output, { mode: 0o700 });
  encryptFile(tools, recipient, manifest, nodePath.join(output, "manifest.age"));
  for (const { path, name } of inputs) {
    encryptFile(tools, recipient, path, nodePath.join(output, name));
  }
}

async function main(): Promise<void> {
  switch (Bun.argv[2]) {
    case "authorize":
      request();
      return;
    case "verify-source":
      await verifySourceBranch();
      return;
    case "revoke-source":
      await github("DELETE", "installation/token");
      return;
    case "configure":
      await configure();
      return;
    case "initialize": {
      const state = stateDirectory();
      await mkdir(state, { mode: 0o700 });
      await install(nodePath.join(state, "tools"));
      return;
    }
    case "build":
      await build();
      return;
    case "seal":
      await seal(true);
      return;
    case "seal-failure":
      await seal(false);
      return;
    case "cleanup":
      await rm(stateDirectory(), { recursive: true, force: true });
      return;
    default:
      throw new Error("Select a supported alpha build operation.");
  }
}

if (import.meta.main) {
  try {
    await main();
  } catch {
    // A public log must not disclose a command's private source, paths or stdout.
    console.error(`The alpha operation failed (${Bun.argv[2] ?? "unknown"}).`);
    process.exitCode = 1;
  }
}
