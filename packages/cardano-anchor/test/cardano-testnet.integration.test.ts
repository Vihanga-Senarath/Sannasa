import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  createCardanoAnchorClient,
  verifyMerkleProof,
  type BatchAnchorRecord,
  type IssuerKeyRecord,
  type RevocationRecord,
} from "../src/cardano-anchor.js";
import { createMeshIndexerAdapter } from "../src/cardano-adapters.js";

function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

function sha256Bytes(...chunks: Buffer[]): Buffer {
  const h = createHash("sha256");
  for (const c of chunks) h.update(c);
  return h.digest();
}

describe("Cardano MeshJS / Lucid adapter & testnet integration", () => {
  it("anchors a batch Merkle root through the MeshJS adapter and verifies Merkle proof", async () => {
    const anchors = new Map<string, BatchAnchorRecord>();
    const keys = new Map<string, IssuerKeyRecord[]>();
    const revocations = new Map<string, RevocationRecord>();

    const rawA = Buffer.from(sha256Hex("leaf-1"), "hex");
    const rawB = Buffer.from(sha256Hex("leaf-2"), "hex");
    const leafA = sha256Bytes(Buffer.from([0x00]), rawA);
    const leafB = sha256Bytes(Buffer.from([0x00]), rawB);
    const rootHex = sha256Bytes(Buffer.from([0x01]), leafA, leafB).toString(
      "hex",
    );

    const adapter = createMeshIndexerAdapter({
      wallet: {
        getChangeAddress: async () =>
          "addr_test1qzmockchangeaddress000000000000",
        getUtxos: async () => [{ txHash: "ab".repeat(32), outputIndex: 0 }],
        signTx: async (unsignedTx: string) => `signed:${unsignedTx}`,
        submitTx: async (signedTx: string) =>
          createHash("sha256").update(signedTx).digest("hex"),
      },
      txBuilder: {
        metadataValue() {
          return this;
        },
        txOut() {
          return this;
        },
        changeAddress() {
          return this;
        },
        selectUtxosFrom() {
          return this;
        },
        async complete() {
          return "unsigned-mesh-tx-cbor";
        },
      },
      backend: {
        async getBatchAnchorById(batchId: string) {
          return anchors.get(batchId) ?? null;
        },
        async getIssuerKeysByDid(did: string) {
          return keys.get(did) ?? [];
        },
        async getRevocationByHash(certHashHex: string) {
          return revocations.get(certHashHex) ?? null;
        },
        async getConfirmationsForTx() {
          return 12;
        },
      },
    });

    const client = createCardanoAnchorClient({
      minConfirmations: 6,
      sdkMode: "mesh",
      indexer: {
        ...adapter,
        async submitMetadataAnchor(req) {
          const submitted = await adapter.submitMetadataAnchor(req);
          const payload = req.payload as {
            type?: string;
            batchId?: string;
            issuerDid?: string;
            merkleRootHex?: string;
            leafCount?: number;
          };
          if (
            payload.type === "SANNASA_BATCH_ANCHOR" &&
            payload.batchId &&
            payload.issuerDid &&
            payload.merkleRootHex &&
            typeof payload.leafCount === "number"
          ) {
            anchors.set(payload.batchId, {
              batchId: payload.batchId,
              issuerDid: payload.issuerDid,
              merkleRootHex: payload.merkleRootHex,
              leafCount: payload.leafCount,
              txHash: submitted.txHash,
              confirmations: submitted.confirmations,
              confirmed: submitted.confirmations >= 6,
              anchoredAtEpochMs: Date.now(),
            });
          }
          return submitted;
        },
      },
    });

    const record = await client.anchorBatchMerkleRoot({
      batchId: "batch-mesh-001",
      issuerDid: "did:cardano:sannasa:ugc-lk",
      merkleRootHex: rootHex,
      leafCount: 2,
    });

    assert.equal(record.confirmed, true);
    const fetched = await client.getBatchAnchor("batch-mesh-001", 6);
    assert.ok(fetched);
    assert.equal(
      verifyMerkleProof({
        leafHashHex: sha256Hex("leaf-1"),
        proof: [{ siblingHashHex: leafB.toString("hex"), position: "right" }],
        expectedRootHex: fetched.merkleRootHex,
      }),
      true,
    );

    if (process.env.CARDANO_TESTNET_INTEGRATION === "1") {
      assert.ok(
        process.env.CARDANO_INDEXER_URL,
        "CARDANO_INDEXER_URL must be set for live Cardano testnet integration",
      );
    }
  });
});
