import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  createMockMidnightClient,
  type DisclosureRequest,
} from "../src/midnight-client.js";

describe("Midnight client wrapper (offline deterministic adapter)", () => {
  it("connects to a mocked Lace provider and generates a proof upon explicit user consent", async () => {
    const client = createMockMidnightClient({
      mockCommitmentHex:
        "1111111111111111111111111111111111111111111111111111111111111111",
    });

    const session = await client.connectLace();
    assert.equal(session.connected, true);
    assert.equal(session.walletKey, "mnLace");

    const request: DisclosureRequest = {
      circuitId: "verify_id_commitment",
      expectedCommitmentHex:
        "1111111111111111111111111111111111111111111111111111111111111111",
      disclosedFields: ["id_commitment_verified"],
    };

    const result = await client.requestProofWithConsent(
      request,
      async () => true,
    );

    assert.equal(result.verified, true);
    assert.deepEqual(result.disclosedFields, ["id_commitment_verified"]);
    assert.equal(typeof result.proofHex, "string");
    assert.ok(result.proofHex.length > 0);
  });

  it("blocks proof generation when the user declines selective-disclosure consent", async () => {
    const client = createMockMidnightClient({
      mockCommitmentHex:
        "2222222222222222222222222222222222222222222222222222222222222222",
    });

    await client.connectLace();

    await assert.rejects(
      () =>
        client.requestProofWithConsent(
          {
            circuitId: "verify_id_commitment",
            expectedCommitmentHex:
              "2222222222222222222222222222222222222222222222222222222222222222",
            disclosedFields: ["id_commitment_verified"],
          },
          async () => false,
        ),
      /Selective disclosure consent denied/,
    );
  });
});
