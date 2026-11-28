import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, it } from "node:test";

const COMPOSE_PATH = resolve("docker-compose.yml");

describe("Local Docker Compose baseline", () => {
  it("defines postgres, minio, vault, and proof-server services with healthchecks and profiles", () => {
    assert.equal(existsSync(COMPOSE_PATH), true);
    const yaml = readFileSync(COMPOSE_PATH, "utf8");

    for (const service of [
      "postgres:",
      "minio:",
      "vault:",
      "midnight-proof-server:",
    ]) {
      assert.match(yaml, new RegExp(`^\\s{2}${service}`, "m"));
    }

    assert.match(yaml, /profiles:/);
    assert.match(yaml, /healthcheck:/i);
    assert.match(yaml, /sannasa_dev/);
  });
});
