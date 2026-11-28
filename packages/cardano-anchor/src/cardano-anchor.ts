import { createHash } from "node:crypto";

export type IssuerTrustTier = "STATE" | "ACCREDITED" | "COMMUNITY";

export interface IssuerKeyRecord {
  cardanoDid: string;
  trustTier: IssuerTrustTier;
  keyId: string;
  publicKeyHex: string;
  validFromEpochMs: number;
  validToEpochMs: number;
  revokedAtEpochMs?: number;
}

export interface BatchAnchorInput {
  batchId: string;
  issuerDid: string;
  merkleRootHex: string;
  leafCount: number;
  confirmations?: number;
}

export interface BatchAnchorRecord {
  batchId: string;
  issuerDid: string;
  merkleRootHex: string;
  leafCount: number;
  txHash: string;
  confirmations: number;
  confirmed: boolean;
  anchoredAtEpochMs: number;
}

export interface RevocationRecord {
  certId: string;
  certHashHex: string;
  issuerDid: string;
  revokedAtEpochMs: number;
  reasonCode: string;
  txHash?: string;
}

export interface MerkleProofStep {
  siblingHashHex: string;
  position: "left" | "right";
}

export interface CardanoIndexerAdapter {
  queryBatchAnchor: (batchId: string) => Promise<BatchAnchorRecord | null>;
  queryIssuerKeys: (cardanoDid: string) => Promise<IssuerKeyRecord[]>;
  queryRevocation: (certHashHex: string) => Promise<RevocationRecord | null>;
  submitMetadataAnchor: (params: {
    label: number;
    payload: Record<string, unknown>;
  }) => Promise<{ txHash: string; confirmations: number }>;
}

export interface CardanoAnchorClientConfig {
  minConfirmations?: number;
  indexer: CardanoIndexerAdapter;
  sdkMode?: "mesh" | "lucid";
}

export interface CardanoAnchorClient {
  registerIssuerKey: (record: IssuerKeyRecord) => Promise<void>;
  getIssuerKeys: (cardanoDid: string) => Promise<IssuerKeyRecord[]>;
  isIssuerKeyValidAt: (
    cardanoDid: string,
    keyId: string,
    atEpochMs: number,
  ) => Promise<boolean>;
  anchorBatchMerkleRoot: (
    input: BatchAnchorInput,
  ) => Promise<BatchAnchorRecord>;
  getBatchAnchor: (
    batchId: string,
    requiredConfirmations?: number,
  ) => Promise<BatchAnchorRecord | null>;
  publishRevocation: (record: RevocationRecord) => Promise<RevocationRecord>;
  isCertificateRevoked: (certHashHex: string) => Promise<boolean>;
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const ANCHOR_METADATA_LABEL = 7740;

function assertSha256Hex(value: string, label = "digest"): string {
  const normalized = value.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(normalized)) {
    throw new Error(`Invalid 32-byte hex digest for ${label}`);
  }
  return normalized;
}

function parseDigestBytes(value: string, label: string): Buffer {
  return Buffer.from(assertSha256Hex(value, label), "hex");
}

function hashDomainBytes(...chunks: Buffer[]): Buffer {
  const hash = createHash("sha256");
  for (const chunk of chunks) {
    hash.update(chunk);
  }
  return hash.digest();
}

export function verifyMerkleProof(params: {
  leafHashHex: string;
  proof: ReadonlyArray<MerkleProofStep>;
  expectedRootHex: string;
}): boolean {
  try {
    const leafBytes = parseDigestBytes(params.leafHashHex, "leafHashHex");
    const expectedRootBytes = parseDigestBytes(
      params.expectedRootHex,
      "expectedRootHex",
    );

    let currentBytes = hashDomainBytes(Buffer.from([0x00]), leafBytes);

    for (const step of params.proof) {
      const siblingBytes = parseDigestBytes(
        step.siblingHashHex,
        "siblingHashHex",
      );
      currentBytes =
        step.position === "left"
          ? hashDomainBytes(Buffer.from([0x01]), siblingBytes, currentBytes)
          : hashDomainBytes(Buffer.from([0x01]), currentBytes, siblingBytes);
    }

    return currentBytes.equals(expectedRootBytes);
  } catch {
    return false;
  }
}

export function createCardanoAnchorClient(
  config: CardanoAnchorClientConfig,
): CardanoAnchorClient {
  const defaultMinConfirmations = config.minConfirmations ?? 6;
  const localIssuerKeys = new Map<string, IssuerKeyRecord[]>();
  const localRevocations = new Map<string, RevocationRecord>();

  return {
    async registerIssuerKey(record: IssuerKeyRecord): Promise<void> {
      if (record.validToEpochMs <= record.validFromEpochMs) {
        throw new Error(
          "Key validToEpochMs must be greater than validFromEpochMs",
        );
      }
      const existing = localIssuerKeys.get(record.cardanoDid) ?? [];
      const filtered = existing.filter((k) => k.keyId !== record.keyId);
      filtered.push({ ...record });
      localIssuerKeys.set(record.cardanoDid, filtered);
    },

    async getIssuerKeys(cardanoDid: string): Promise<IssuerKeyRecord[]> {
      const remoteKeys = await config.indexer.queryIssuerKeys(cardanoDid);
      const cachedKeys = localIssuerKeys.get(cardanoDid) ?? [];
      const merged = new Map<string, IssuerKeyRecord>();
      for (const k of remoteKeys) merged.set(k.keyId, k);
      for (const k of cachedKeys) merged.set(k.keyId, k);
      return Array.from(merged.values());
    },

    async isIssuerKeyValidAt(
      cardanoDid: string,
      keyId: string,
      atEpochMs: number,
    ): Promise<boolean> {
      const keys = await this.getIssuerKeys(cardanoDid);
      const key = keys.find((item) => item.keyId === keyId);
      if (!key) return false;
      if (atEpochMs < key.validFromEpochMs || atEpochMs > key.validToEpochMs) {
        return false;
      }
      if (
        typeof key.revokedAtEpochMs === "number" &&
        atEpochMs >= key.revokedAtEpochMs
      ) {
        return false;
      }
      return true;
    },

    async anchorBatchMerkleRoot(
      input: BatchAnchorInput,
    ): Promise<BatchAnchorRecord> {
      const rootHex = assertSha256Hex(input.merkleRootHex, "merkleRootHex");
      if (!Number.isInteger(input.leafCount) || input.leafCount <= 0) {
        throw new Error("leafCount must be a positive integer");
      }

      const submitted = await config.indexer.submitMetadataAnchor({
        label: ANCHOR_METADATA_LABEL,
        payload: {
          type: "SANNASA_BATCH_ANCHOR",
          batchId: input.batchId,
          issuerDid: input.issuerDid,
          merkleRootHex: rootHex,
          leafCount: input.leafCount,
        },
      });

      const confirmations = input.confirmations ?? submitted.confirmations;
      return {
        batchId: input.batchId,
        issuerDid: input.issuerDid,
        merkleRootHex: rootHex,
        leafCount: input.leafCount,
        txHash: submitted.txHash,
        confirmations,
        confirmed: confirmations >= defaultMinConfirmations,
        anchoredAtEpochMs: Date.now(),
      };
    },

    async getBatchAnchor(
      batchId: string,
      requiredConfirmations = defaultMinConfirmations,
    ): Promise<BatchAnchorRecord | null> {
      const record = await config.indexer.queryBatchAnchor(batchId);
      if (!record) return null;
      if (record.confirmations < requiredConfirmations) {
        return null;
      }
      return record;
    },

    async publishRevocation(
      record: RevocationRecord,
    ): Promise<RevocationRecord> {
      const certHashHex = assertSha256Hex(record.certHashHex, "certHashHex");
      const submitted = await config.indexer.submitMetadataAnchor({
        label: ANCHOR_METADATA_LABEL,
        payload: {
          type: "SANNASA_REVOCATION",
          certId: record.certId,
          certHashHex,
          issuerDid: record.issuerDid,
          revokedAtEpochMs: record.revokedAtEpochMs,
          reasonCode: record.reasonCode,
        },
      });

      const stored: RevocationRecord = {
        ...record,
        certHashHex,
        txHash: submitted.txHash,
      };
      localRevocations.set(certHashHex, stored);
      return stored;
    },

    async isCertificateRevoked(certHashHex: string): Promise<boolean> {
      const normalized = assertSha256Hex(certHashHex, "certHashHex");
      if (localRevocations.has(normalized)) return true;
      const remote = await config.indexer.queryRevocation(normalized);
      return remote !== null;
    },
  };
}

export function createMockCardanoAnchorClient(
  minConfirmations = 6,
): CardanoAnchorClient {
  const anchorsByBatchId = new Map<string, BatchAnchorRecord>();

  return createCardanoAnchorClient({
    minConfirmations,
    indexer: {
      async queryBatchAnchor(batchId: string) {
        return anchorsByBatchId.get(batchId) ?? null;
      },
      async queryIssuerKeys() {
        return [];
      },
      async queryRevocation() {
        return null;
      },
      async submitMetadataAnchor(params) {
        const txHash = createHash("sha256")
          .update(JSON.stringify(params.payload), "utf8")
          .digest("hex");

        const payload = params.payload as {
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
          const confirmations = minConfirmations + 1;
          anchorsByBatchId.set(payload.batchId, {
            batchId: payload.batchId,
            issuerDid: payload.issuerDid,
            merkleRootHex: payload.merkleRootHex,
            leafCount: payload.leafCount,
            txHash,
            confirmations,
            confirmed: confirmations >= minConfirmations,
            anchoredAtEpochMs: Date.now(),
          });
        }

        return { txHash, confirmations: minConfirmations + 1 };
      },
    },
  });
}
