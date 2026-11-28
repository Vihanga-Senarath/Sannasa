import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { resolve } from "node:path";

const rootDir = resolve(".");
const compactFile = resolve(rootDir, "contracts/midnight/id_commitment.compact");
const outDir = resolve(rootDir, "contracts/midnight/artifacts");

if (!existsSync(compactFile)) {
  console.error(`Missing Compact circuit at ${compactFile}`);
  process.exit(1);
}

const compilerCandidates = [
  { bin: "compactc", args: [compactFile, outDir] },
  { bin: "compact", args: ["compile", compactFile, outDir] },
];

let compiled = false;
for (const candidate of compilerCandidates) {
  const probe = spawnSync(candidate.bin, ["--version"], {
    encoding: "utf8",
    shell: process.platform === "win32",
  });
  if (probe.status === 0) {
    console.log(`Using ${candidate.bin}: ${probe.stdout.trim()}`);
    const run = spawnSync(candidate.bin, candidate.args, {
      stdio: "inherit",
      shell: process.platform === "win32",
    });
    if (run.status !== 0) {
      process.exit(run.status ?? 1);
    }
    compiled = true;
    break;
  }
}

if (!compiled) {
  console.warn("compactc/compact CLI not found in PATH; skipping native .compact binary build and running deterministic witness suite.");
}

const tsc = spawnSync("npx", ["tsc"], {
  stdio: "inherit",
  shell: process.platform === "win32",
});
if (tsc.status !== 0) {
  process.exit(tsc.status ?? 1);
}

const tests = spawnSync("node", ["--test", "dist/contracts/midnight/test/id-commitment-circuit.test.js", "dist/packages/midnight-client/test/midnight-client.test.js", "dist/packages/cardano-anchor/test/cardano-anchor.test.js"], {
  stdio: "inherit",
  shell: process.platform === "win32",
});
process.exit(tests.status ?? 1);
