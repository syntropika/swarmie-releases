import { afterEach, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import nodePath from "node:path";

import { consume, execute, keygen, payload, validateRequest } from "./transport.ts";

let tools: string;
let directory: string;

beforeAll(() => {
  const configured = process.env.SMOKE_TEST_AGE_TOOLS;
  if (configured === undefined || configured.length === 0) {
    throw new Error("Set SMOKE_TEST_AGE_TOOLS to the pinned age installation directory.");
  }
  tools = configured;
});

beforeEach(async () => {
  directory = await mkdtemp(nodePath.join(tmpdir(), "encrypted-smoke-test-"));
});

afterEach(async () => {
  await rm(directory, { recursive: true });
});

async function encryptedFixture() {
  const key = nodePath.join(directory, "key");
  await keygen(tools, key);
  const recipient = await readFile(nodePath.join(key, "recipient.txt"), "utf-8");
  const expected = payload("a".repeat(32), "b".repeat(40), "c".repeat(40), "123", "1");
  const suffix = process.platform === "win32" ? ".exe" : "";
  const encrypted = execute(
    [nodePath.join(tools, "age", `age${suffix}`), "--encrypt", "--recipient", recipient],
    JSON.stringify(expected),
  );
  const ciphertext = nodePath.join(directory, "payload.age");
  await writeFile(ciphertext, encrypted);
  return { identity: nodePath.join(key, "identity.txt"), ciphertext, expected };
}

describe("encrypted result transport", () => {
  test("recovers only the source-bound fixture", async () => {
    const result = await encryptedFixture();
    const output = nodePath.join(directory, "verified");
    await consume(tools, result.identity, result.ciphertext, output, result.expected);
    expect(await Bun.file(nodePath.join(output, "manifest.json")).json()).toEqual(result.expected);
    expect(await readFile(nodePath.join(output, "fixture.txt"), "utf-8")).toBe(
      result.expected.fixture,
    );
    const ciphertext = await Bun.file(result.ciphertext).text();
    expect(ciphertext.includes(result.expected.fixture)).toBe(false);
  });

  test("rejects a result for another source commit", async () => {
    const result = await encryptedFixture();
    const output = nodePath.join(directory, "rejected");
    await assert.rejects(
      consume(tools, result.identity, result.ciphertext, output, {
        ...result.expected,
        source_sha: "d".repeat(40),
      }),
      /does not match/u,
    );
    expect(await Bun.file(nodePath.join(output, "fixture.txt")).exists()).toBe(false);
  });

  test("rejects a result for another request", async () => {
    const result = await encryptedFixture();
    await assert.rejects(
      consume(tools, result.identity, result.ciphertext, nodePath.join(directory, "rejected"), {
        ...result.expected,
        request_id: "d".repeat(32),
      }),
      /does not match/u,
    );
  });

  test("rejects a wrong private key", async () => {
    const result = await encryptedFixture();
    const key = nodePath.join(directory, "wrong-key");
    await keygen(tools, key);
    await assert.rejects(
      consume(
        tools,
        nodePath.join(key, "identity.txt"),
        result.ciphertext,
        nodePath.join(directory, "rejected"),
        result.expected,
      ),
      /subprocess failed/u,
    );
  });

  test("rejects a modified ciphertext without writing plaintext", async () => {
    const result = await encryptedFixture();
    const bytes = await Bun.file(result.ciphertext).bytes();
    const last = bytes.at(-1);
    if (last === undefined) {
      throw new Error("The test ciphertext is empty.");
    }
    bytes.set([(last + 1) % 256], bytes.length - 1);
    await writeFile(result.ciphertext, bytes);
    const output = nodePath.join(directory, "rejected");
    await assert.rejects(
      consume(tools, result.identity, result.ciphertext, output, result.expected),
      /subprocess failed/u,
    );
    expect(await Bun.file(nodePath.join(output, "fixture.txt")).exists()).toBe(false);
  });

  test("refuses invalid request identifiers", () => {
    expect(() => {
      validateRequest("../other", "b".repeat(40));
    }).toThrow("request identifier");
    expect(() => {
      validateRequest("a".repeat(32), "main");
    }).toThrow("source revision");
  });
});
