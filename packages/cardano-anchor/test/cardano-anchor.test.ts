import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  createMockCardanoAnchorClient,
  verifyMerkleProof,
  type MerkleProofStep,
} from "../src/cardano-anchor.js";

function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

function sha256Bytes(...chunks: Buffer[]): Buffer {
  const hash = createHash("sha256");
  for (const chunk of chunks) {
    hash.update(chunk);
  }
  return hash.digest();
}

function buildTwoLeafBatch(
  leafA: string,
  leafB: string,
): {
  rootHex: string;
  proofForA: MerkleProofStep[];
} {
  const rawA = Buffer.from(sha256Hex(leafA), "hex");
  const rawB = Buffer.from(sha256Hex(leafB), "hex");
  const leafHashA = sha256Bytes(Buffer.from([0x00]), rawA);
  const leafHashB = sha256Bytes(Buffer.from([0x00]), rawB);
  const rootHex = sha256Bytes(
    Buffer.from([0x01]),
    leafHashA,
    leafHashB,
  ).toString("hex");

  return {
    rootHex,
    proofForA: [
      { siblingHashHex: leafHashB.toString("hex"), position: "right" },
    ],
  };
}

describe("Cardano trust anchor client (offline deterministic tests)", () => {
  it("anchors a batch Merkle root and verifies a Merkle proof against the anchored root", async () => {
    const client = createMockCardanoAnchorClient();
    const payloadHashA = sha256Hex("cert-payload-1");
    const { rootHex, proofForA } = buildTwoLeafBatch(
      "cert-payload-1",
      "cert-payload-2",
    );

    const tx = await client.anchorBatchMerkleRoot({
      batchId: "batch-2026-001",
      issuerDid: "did:cardano:sannasa:ugc-lk",
      merkleRootHex: rootHex,
      leafCount: 2,
      confirmations: 12,
    });

    assert.ok(tx.txHash.length > 0);
    assert.equal(tx.confirmed, true);

    const anchored = await client.getBatchAnchor("batch-2026-001", 6);
    assert.ok(anchored);
    assert.equal(anchored.merkleRootHex, rootHex);

    const isValidProof = verifyMerkleProof({
      leafHashHex: payloadHashA,
      proof: proofForA,
      expectedRootHex: anchored.merkleRootHex,
    });
    assert.equal(isValidProof, true);
  });

  it("enforces issuer key valid_from / valid_to / revoked_at windows and revocation status", async () => {
    const client = createMockCardanoAnchorClient();

    await client.registerIssuerKey({
      cardanoDid: "did:cardano:sannasa:ministry-edu",
      trustTier: "STATE",
      keyId: "key-v1",
      publicKeyHex: "aa".repeat(32),
      validFromEpochMs: 1_700_000_000_000,
      validToEpochMs: 1_800_000_000_000,
      revokedAtEpochMs: 1_750_000_000_000,
    });

    const validHistorical = await client.isIssuerKeyValidAt(
      "did:cardano:sannasa:ministry-edu",
      "key-v1",
      1_720_000_000_000,
    );
    assert.equal(validHistorical, true);

    const afterRevocation = await client.isIssuerKeyValidAt(
      "did:cardano:sannasa:ministry-edu",
      "key-v1",
      1_760_000_000_000,
    );
    assert.equal(afterRevocation, false);

    const afterExpiry = await client.isIssuerKeyValidAt(
      "did:cardano:sannasa:ministry-edu",
      "key-v1",
      1_850_000_000_000,
    );
    assert.equal(afterExpiry, false);

    const certHash = sha256Hex("cert-to-revoke");
    assert.equal(await client.isCertificateRevoked(certHash), false);

    await client.publishRevocation({
      certId: "cert-001",
      certHashHex: certHash,
      issuerDid: "did:cardano:sannasa:ministry-edu",
      revokedAtEpochMs: 1_760_000_000_000,
      reasonCode: "SUPERSEDED_BY_CORRECTION",
    });

    assert.equal(await client.isCertificateRevoked(certHash), true);
  });

  it("rejects raw PII or unhashed strings in on-chain anchor and revocation payloads", async () => {
    const client = createMockCardanoAnchorClient();

    await assert.rejects(
      () =>
        client.anchorBatchMerkleRoot({
          batchId: "batch-bad",
          issuerDid: "did:cardano:sannasa:ugc-lk",
          merkleRootHex: "200012345678",
          leafCount: 1,
          confirmations: 12,
        }),
      /Invalid 32-byte hex digest/,
    );

    await assert.rejects(
      () =>
        client.publishRevocation({
          certId: "cert-bad",
          certHashHex: "851234567V",
          issuerDid: "did:cardano:sannasa:ugc-lk",
          revokedAtEpochMs: 1_760_000_000_000,
          reasonCode: "INVALID_RECORD",
        }),
      /Invalid 32-byte hex digest/,
    );
  });
});
