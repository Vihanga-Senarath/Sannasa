import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, it } from "node:test";

const WORKFLOW_PATH = resolve(".github/workflows/ci.yml");

describe("GitHub Actions CI workflow", () => {
  it("exists, triggers on pull requests, and enforces typecheck, lint, unit tests, and circuit/integration checks", () => {
    assert.equal(existsSync(WORKFLOW_PATH), true);
    const yaml = readFileSync(WORKFLOW_PATH, "utf8");

    assert.match(yaml, /pull_request:/);
    assert.match(yaml, /typecheck|tsc --noEmit/i);
    assert.match(yaml, /lint/i);
    assert.match(yaml, /unit.*test|node --test/i);
    assert.match(yaml, /circuit|integration/i);
  });
});
