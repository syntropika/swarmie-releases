import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import nodePath from "node:path";
import { parseArgs } from "node:util";

const version = "1.4.0";
const fixture = "Swarmie encrypted artifact smoke test.\n";
const archives = new Map([
  [
    "linux-x64",
    {
      name: "linux-amd64.tar.gz",
      sha256: "63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd",
    },
  ],
  [
    "linux-arm64",
    {
      name: "linux-arm64.tar.gz",
      sha256: "2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436",
    },
  ],
  [
    "darwin-x64",
    {
      name: "darwin-amd64.tar.gz",
      sha256: "1e85787809b37cd1917f67029f47f47ee9c9940545beb1f60e08ee5feac3fade",
    },
  ],
  [
    "darwin-arm64",
    {
      name: "darwin-arm64.tar.gz",
      sha256: "4df1e454ac5385da12332df159e74c1c834cd59aac80dc084d0dcac3a9ce4876",
    },
  ],
  [
    "win32-arm64",
    {
      name: "windows-arm64.zip",
      sha256: "30ba340886f9841ba92b6b53c486356ba80d6f8646894e7397cce73d7b5d22a3",
    },
  ],
  [
    "win32-x64",
    {
      name: "windows-amd64.zip",
      sha256: "127128b0b996b289f83515cf623665c720260cbfbb3546fbf5954e5f50b7b45f",
    },
  ],
]);

class TransportError extends Error {
  override name = "TransportError";
}

export function requireValue(condition: boolean, message: string): asserts condition {
  if (!condition) {
    throw new TransportError(message);
  }
}

function environment(name: string): string {
  const value = process.env[name];
  requireValue(value !== undefined && value.length > 0, `Missing ${name}.`);
  return value;
}

export function execute(command: string[], input?: string | Uint8Array, timeout = 60_000): Buffer {
  const [executable, ...args] = command;
  requireValue(executable !== undefined && executable.length > 0, "Select an executable.");
  const result = spawnSync(executable, args, { input, timeout, maxBuffer: 4 * 1024 * 1024 });
  requireValue(
    result.error === undefined && result.status === 0,
    "The transport subprocess failed.",
  );
  return result.stdout;
}

function age(tools: string, name: string, args: string[], input?: string): Buffer {
  const suffix = process.platform === "win32" ? ".exe" : "";
  return execute([nodePath.join(nodePath.resolve(tools), "age", name + suffix), ...args], input);
}

export function encryptFile(
  tools: string,
  recipient: string,
  input: string,
  output: string,
): void {
  const name = process.platform === "win32" ? "age.exe" : "age";
  execute(
    [
      nodePath.join(nodePath.resolve(tools), "age", name),
      "--encrypt",
      "--recipient",
      recipient,
      "--output",
      output,
      input,
    ],
    undefined,
    10 * 60_000,
  );
}

export async function install(directory: string): Promise<void> {
  const archive = archives.get(`${process.platform}-${process.arch}`);
  requireValue(archive !== undefined, "The current platform has no pinned age archive.");
  const url = `https://github.com/FiloSottile/age/releases/download/v${version}/age-v${version}-${archive.name}`;
  const response = await fetch(url, { signal: AbortSignal.timeout(60_000) });
  requireValue(response.ok, "The age download failed.");
  const bytes = new Uint8Array(await response.arrayBuffer());
  requireValue(
    bytes.length <= 32 * 1024 * 1024 &&
      createHash("sha256").update(bytes).digest("hex") === archive.sha256,
    "The age archive digest is invalid.",
  );
  await mkdir(directory, { mode: 0o700 });
  const path = nodePath.join(directory, archive.name);
  await writeFile(path, bytes, { flag: "wx", mode: 0o600 });
  const extractor =
    process.platform === "win32"
      ? nodePath.join(environment("SystemRoot"), "System32", "tar.exe")
      : "tar";
  execute([extractor, "-xf", path, "-C", directory]);
  requireValue(
    age(directory, "age", ["--version"]).toString().trim() === `v${version}`,
    "Invalid age version.",
  );
  await rm(path);
}

export function validateRequest(requestId: string, sourceSha: string): void {
  requireValue(/^[0-9a-f]{32}$/u.test(requestId), "Invalid request identifier.");
  requireValue(/^[0-9a-f]{40}$/u.test(sourceSha), "Invalid source revision.");
}

export function authorize(): void {
  validateRequest(environment("REQUEST_ID"), environment("SOURCE_SHA"));
  requireValue(
    /^age1(?:pq1)?[0-9a-z]{50,2500}$/u.test(environment("RECIPIENT")),
    "Supply one public age recipient.",
  );
  const actors: unknown = JSON.parse(environment("ALLOWED_ACTORS"));
  requireValue(
    Array.isArray(actors) &&
      actors.length > 0 &&
      actors.every((actor: unknown) => typeof actor === "string" && actor.length > 0),
    "Configure ENCRYPTED_SMOKE_ACTORS as a nonempty JSON list.",
  );
  const allowed = new Set(actors.map((actor: string) => actor.toLowerCase()));
  for (const field of ["GITHUB_ACTOR", "GITHUB_TRIGGERING_ACTOR"]) {
    requireValue(allowed.has(environment(field).toLowerCase()), "This actor cannot run the test.");
  }
  requireValue(environment("GITHUB_REF") === "refs/heads/main", "Use the main workflow revision.");
}

export function payload(
  requestId: string,
  sourceSha: string,
  revision: string,
  runId: string,
  attempt: string,
) {
  validateRequest(requestId, sourceSha);
  requireValue(/^[0-9a-f]{40}$/u.test(revision), "Invalid runner revision.");
  requireValue(
    /^[1-9][0-9]*$/u.test(runId) && /^[1-9][0-9]*$/u.test(attempt),
    "Invalid execution identity.",
  );
  return {
    schema: 1,
    request_id: requestId,
    source_sha: sourceSha,
    runner_revision: revision,
    run_id: runId,
    run_attempt: attempt,
    target: "windows-x64-smoke",
    fixture,
  };
}

export async function keygen(tools: string, directory: string): Promise<void> {
  await mkdir(directory, { mode: 0o700 });
  const identity = nodePath.join(directory, "identity.txt");
  await writeFile(identity, age(tools, "age-keygen", []), { flag: "wx", mode: 0o600 });
  await chmod(identity, 0o600);
  const recipient = age(tools, "age-keygen", ["-y", identity]).toString().trim();
  await writeFile(nodePath.join(directory, "recipient.txt"), recipient, { flag: "wx" });
}

export async function produce(tools: string, directory: string): Promise<void> {
  const result = payload(
    environment("REQUEST_ID"),
    environment("SOURCE_SHA"),
    environment("GITHUB_SHA"),
    environment("GITHUB_RUN_ID"),
    environment("GITHUB_RUN_ATTEMPT"),
  );
  await mkdir(directory, { mode: 0o700 });
  const ciphertext = age(
    tools,
    "age",
    ["--encrypt", "--recipient", environment("RECIPIENT")],
    JSON.stringify(result),
  );
  await writeFile(nodePath.join(directory, "payload.age"), ciphertext, { flag: "wx", mode: 0o600 });
}

export async function consume(
  tools: string,
  identity: string,
  ciphertext: string,
  output: string,
  expected: unknown,
): Promise<void> {
  requireValue(Bun.file(ciphertext).size <= 1024 * 1024, "The smoke ciphertext is too large.");
  const plaintext = age(tools, "age", ["--decrypt", "--identity", identity, ciphertext]);
  const actual: unknown = JSON.parse(plaintext.toString());
  requireValue(
    Bun.deepEquals(actual, expected),
    "The result does not match the authorized request.",
  );
  await mkdir(output, { mode: 0o700 });
  await writeFile(nodePath.join(output, "fixture.txt"), fixture, { flag: "wx", mode: 0o600 });
  await writeFile(
    nodePath.join(output, "manifest.json"),
    `${JSON.stringify(expected, null, 2)}\n`,
    {
      flag: "wx",
      mode: 0o600,
    },
  );
}

async function main(): Promise<void> {
  const { positionals, values } = parseArgs({
    args: Bun.argv.slice(2),
    allowPositionals: true,
    options: Object.fromEntries(
      ["tools", "directory", "identity", "ciphertext", "output", "expected"].map((name) => [
        name,
        { type: "string" as const },
      ]),
    ),
  });
  const option = (name: string): string => {
    const value = values[name];
    requireValue(typeof value === "string", `Supply --${name}.`);
    return value;
  };
  const [command] = positionals;
  requireValue(command !== undefined, "Select a transport operation.");
  switch (command) {
    case "install": {
      await install(option("directory"));
      return;
    }
    case "keygen": {
      await keygen(option("tools"), option("directory"));
      return;
    }
    case "produce": {
      await produce(option("tools"), option("directory"));
      return;
    }
    case "consume": {
      await consume(
        option("tools"),
        option("identity"),
        option("ciphertext"),
        option("output"),
        JSON.parse(await readFile(option("expected"), "utf-8")),
      );
      return;
    }
    case "authorize": {
      authorize();
      return;
    }
    case "cleanup": {
      await Promise.all(
        ["encrypted-smoke-age", "encrypted-smoke-result"].map(async (name) => {
          await rm(
            nodePath.join(
              environment("RUNNER_TEMP"),
              `${name}-${environment("GITHUB_RUN_ID")}-${environment("GITHUB_RUN_ATTEMPT")}`,
            ),
            { recursive: true, force: true },
          );
        }),
      );
      return;
    }
    default: {
      throw new Error("Select a transport operation.");
    }
  }
}

if (import.meta.main) {
  try {
    await main();
  } catch (error) {
    console.error(
      error instanceof TransportError
        ? error.message
        : "The encrypted artifact transport operation failed.",
    );
    process.exitCode = 1;
  }
}
