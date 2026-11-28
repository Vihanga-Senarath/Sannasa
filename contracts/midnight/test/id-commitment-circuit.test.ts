import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

interface ValidFixture {
  name: string;
  normalized_id: string;
  subject_secret_salt: string;
}

interface InvalidFixture {
  name: string;
  normalized_id: string;
  witness_id: string;
  witness_salt: string;
  override_expected_commitment_hex?: string;
  reason: string;
}

interface WitnessFixtures {
  valid_cases: ValidFixture[];
  invalid_cases: InvalidFixture[];
}

function expectedIdCommitmentHex(normalizedId: string, salt: string): string {
  return createHash("sha256")
    .update("sannasa:id_commitment:v1\0", "utf8")
    .update(normalizedId, "utf8")
    .update("\0", "utf8")
    .update(salt, "utf8")
    .digest("hex");
}

function evaluateWitnessProof(params: {
  witnessNormalizedId: string;
  witnessSalt: string;
  expectedCommitmentHex: string;
  discloseVerifiedFlag: boolean;
}): {
  verified: boolean;
  disclosedCommitmentHex: string;
  disclosedClaim: "ID_COMMITMENT_VERIFIED" | null;
} {
  const computedHex = expectedIdCommitmentHex(
    params.witnessNormalizedId,
    params.witnessSalt,
  );

  if (computedHex !== params.expectedCommitmentHex) {
    throw new Error("Witness commitment verification failed");
  }

  return {
    verified: params.discloseVerifiedFlag,
    disclosedCommitmentHex: params.expectedCommitmentHex,
    disclosedClaim: params.discloseVerifiedFlag
      ? "ID_COMMITMENT_VERIFIED"
      : null,
  };
}

describe("Midnight Compact id_commitment witness fixtures", () => {
  const fixturesPath = resolve("contracts/midnight/test/fixtures.json");
  const fixtures = JSON.parse(
    readFileSync(fixturesPath, "utf8"),
  ) as WitnessFixtures;

  for (const fx of fixtures.valid_cases) {
    it(`accepts valid witness for ${fx.name} without leaking raw ID or salt`, () => {
      const commitmentHex = expectedIdCommitmentHex(
        fx.normalized_id,
        fx.subject_secret_salt,
      );

      const result = evaluateWitnessProof({
        witnessNormalizedId: fx.normalized_id,
        witnessSalt: fx.subject_secret_salt,
        expectedCommitmentHex: commitmentHex,
        discloseVerifiedFlag: true,
      });

      assert.equal(result.verified, true);
      assert.equal(result.disclosedCommitmentHex, commitmentHex);
      assert.equal(result.disclosedClaim, "ID_COMMITMENT_VERIFIED");

      const serialized = JSON.stringify(result);
      assert.equal(serialized.includes(fx.normalized_id), false);
      assert.equal(serialized.includes(fx.subject_secret_salt), false);
    });
  }

  for (const fx of fixtures.invalid_cases) {
    it(`rejects invalid witness (${fx.reason}) without leaking raw ID or salt`, () => {
      const validCase = fixtures.valid_cases.find(
        (v) => v.normalized_id === fx.normalized_id,
      );
      assert.ok(
        validCase,
        `Missing matching valid_case for normalized_id fixture`,
      );

      const targetCommitmentHex =
        fx.override_expected_commitment_hex ??
        expectedIdCommitmentHex(
          fx.normalized_id,
          validCase.subject_secret_salt,
        );

      assert.throws(
        () =>
          evaluateWitnessProof({
            witnessNormalizedId: fx.witness_id,
            witnessSalt: fx.witness_salt,
            expectedCommitmentHex: targetCommitmentHex,
            discloseVerifiedFlag: true,
          }),
        (err: unknown) => {
          const message = err instanceof Error ? err.message : String(err);
          assert.equal(message.includes(fx.witness_id), false);
          assert.equal(message.includes(fx.witness_salt), false);
          assert.equal(message.includes(fx.normalized_id), false);
          return true;
        },
      );
    });
  }
});
