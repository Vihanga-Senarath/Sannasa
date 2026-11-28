import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { describe, it } from "node:test";
import {
  buildSignedCredentialBundle,
  renderCredentialPdfBuffer,
} from "../src/artifact-qr.js";
import {
  computePayloadHash,
  type VerifiableCredentialPayload,
} from "../src/canonical.js";
import { buildMerkleTree, generateMerkleProof } from "../src/merkle.js";
import {
  verifyCredentialById,
  verifyUploadedArtifact,
  type AuditEventRecord,
  type CertificateRecord,
  type InstitutionKeyRecord,
  type InstitutionRecord,
  type IssuanceBatchRecord,
  type VerifierContext,
} from "../src/public-verifier.js";

const BASE_CREDENTIAL: VerifiableCredentialPayload = {
  credential_id: "550e8400-e29b-41d4-a716-446655440000",
  schema_version: "1.0.0",
  issuer: {
    institution_id: "11111111-1111-4111-8111-111111111111",
    cardano_did: "did:cardano:preprod:sannasa-issuer-01",
    trust_tier: "STATE",
  },
  subject_ref: {
    subject_uuid: "22222222-2222-4222-8222-222222222222",
    id_commitment:
      "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  },
  credential_type: "ACADEMIC_TRANSCRIPT",
  claims: {
    program: "B.Sc. Computer Science",
    honors: "First Class",
    credits: 120,
  },
  issued_at: "2026-06-01T00:00:00.000Z",
  expires_at: null,
};

function createFixtureContext() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey
    .export({ type: "pkcs8", format: "pem" })
    .toString();
  const publicPem = publicKey
    .export({ type: "spki", format: "pem" })
    .toString();

  const payloadHash = computePayloadHash(BASE_CREDENTIAL);
  const tree = buildMerkleTree([payloadHash]);
  const merkleProof = generateMerkleProof(tree, 0);

  const bundle = buildSignedCredentialBundle({
    credential: BASE_CREDENTIAL,
    payload_hash: payloadHash,
    merkle_proof: merkleProof,
    signing_key_id: "33333333-3333-4333-8333-333333333333",
    private_key_pem: privatePem,
    holder_display_name: "Nimal Perera",
  });
  const pdfBuffer = renderCredentialPdfBuffer(bundle);

  const institution: InstitutionRecord = {
    id: BASE_CREDENTIAL.issuer.institution_id,
    name: "University of Colombo",
    registration_no: "UGC-SL-001",
    trust_tier: "STATE",
    cardano_did: BASE_CREDENTIAL.issuer.cardano_did,
    status: "ACTIVE",
  };

  const key: InstitutionKeyRecord = {
    id: "33333333-3333-4333-8333-333333333333",
    institution_id: institution.id,
    public_key: publicPem,
    valid_from: "2026-01-01T00:00:00.000Z",
    valid_to: "2027-01-01T00:00:00.000Z",
    revoked_at: null,
  };

  const batch: IssuanceBatchRecord = {
    id: "44444444-4444-4444-8444-444444444444",
    institution_id: institution.id,
    merkle_root: tree.root,
    cardano_tx_hash: "tx_cardano_preprod_abc123",
    midnight_tx_hash: null,
    status: "ANCHORED",
    anchored_at: "2026-06-01T01:00:00.000Z",
  };

  const cert: CertificateRecord = {
    id: BASE_CREDENTIAL.credential_id,
    batch_id: batch.id,
    subject_id: BASE_CREDENTIAL.subject_ref.subject_uuid,
    institution_id: institution.id,
    signing_key_id: key.id,
    credential_type: BASE_CREDENTIAL.credential_type,
    payload_hash: payloadHash,
    id_commitment: BASE_CREDENTIAL.subject_ref.id_commitment,
    merkle_proof_json: merkleProof,
    artifact_uri: `s3://sannasa-artifacts/certs/${BASE_CREDENTIAL.credential_id}.pdf`,
    signature: bundle.signature_base64,
    issued_at: BASE_CREDENTIAL.issued_at,
    expires_at: null,
    status: "ACTIVE",
    revocation_reason: null,
    superseded_by_cert_id: null,
    bundle,
    pdf_bytes: pdfBuffer,
  };

  const auditEvents: AuditEventRecord[] = [];

  const ctx: VerifierContext = {
    nowIso: "2026-07-01T00:00:00.000Z",
    getCertificateById: async (id) => (id === cert.id ? { ...cert } : null),
    findCertificateByPayloadHash: async (hash) =>
      hash.toLowerCase() === cert.payload_hash ? { ...cert } : null,
    getInstitutionById: async (id) =>
      id === institution.id ? { ...institution } : null,
    getKeyById: async (id) => (id === key.id ? { ...key } : null),
    getBatchById: async (id) => (id === batch.id ? { ...batch } : null),
    appendAuditLog: async (event) => {
      auditEvents.push(event);
    },
  };

  return { ctx, cert, key, bundle, pdfBuffer, auditEvents };
}

describe("Zero-friction public verification flow", () => {
  it("verifies a valid certificate by ID without exposing raw PII or commitment fields", async () => {
    const { ctx, cert, auditEvents } = createFixtureContext();
    const res = await verifyCredentialById(ctx, cert.id);

    assert.equal(res.status, "VALID");
    assert.equal(res.cert_id, cert.id);
    assert.equal(res.payload_hash, cert.payload_hash);
    assert.equal(res.anchor.merkle_root_valid, true);
    assert.equal(res.signature_valid, true);
    assert.equal(res.key_window_valid, true);
    assert.ok(res.issuer);
    assert.equal(res.issuer.name, "University of Colombo");
    
    const serialized = JSON.stringify(res);
    assert.doesNotMatch(
      serialized,
      /id_commitment|subject_uuid|holder_display_name|nic|passport/i,
    );
    assert.equal(auditEvents.length, 1);
    assert.equal(auditEvents[0].action, "PUBLIC_VERIFY_BY_ID");
  });

  it("rejects expired keys, revoked keys at issuance, and revoked/expired certificates", async () => {
    // 1. Key expired prior to issuance
    {
      const { ctx, cert, key } = createFixtureContext();
      key.valid_to = "2026-05-01T00:00:00.000Z";
      const res = await verifyCredentialById(ctx, cert.id);
      assert.equal(res.status, "INVALID");
      assert.equal(res.key_window_valid, false);
    }

    // 2. Key revoked before issuance
    {
      const { ctx, cert, key } = createFixtureContext();
      key.revoked_at = "2026-05-15T00:00:00.000Z";
      const res = await verifyCredentialById(ctx, cert.id);
      assert.equal(res.status, "INVALID");
      assert.equal(res.key_window_valid, false);
    }

    // 3. Certificate revoked
    {
      const { ctx, cert } = createFixtureContext();
      cert.status = "REVOKED";
      cert.revocation_reason = "Superseded by corrected transcript";
      cert.superseded_by_cert_id = "66666666-6666-4666-8666-666666666666";
      const res = await verifyCredentialById(ctx, cert.id);
      assert.equal(res.status, "REVOKED");
      assert.equal(
        res.superseded_by_cert_id,
        "66666666-6666-4666-8666-666666666666",
      );
    }

    // 4. Certificate expired relative to nowIso
    {
      const { ctx, cert } = createFixtureContext();
      cert.expires_at = "2026-06-15T00:00:00.000Z";
      const res = await verifyCredentialById(ctx, cert.id);
      assert.equal(res.status, "EXPIRED");
    }
  });

  it("verifies uploaded JSON bundles and PDF artifacts by matching payload_hash", async () => {
    const { ctx, bundle, pdfBuffer, auditEvents } = createFixtureContext();

    const jsonRes = await verifyUploadedArtifact(ctx, {
      fileName: "credential.json",
      bytes: Buffer.from(JSON.stringify(bundle), "utf8"),
    });
    assert.equal(jsonRes.status, "VALID");
    assert.equal(jsonRes.cert_id, bundle.credential_id);

    const pdfRes = await verifyUploadedArtifact(ctx, {
      fileName: "credential.pdf",
      bytes: pdfBuffer,
    });
    assert.equal(pdfRes.status, "VALID");
    assert.equal(pdfRes.cert_id, bundle.credential_id);

    const tamperedRes = await verifyUploadedArtifact(ctx, {
      fileName: "tampered.json",
      bytes: Buffer.from(
        JSON.stringify({ ...bundle, payload_hash: "a".repeat(64) }),
        "utf8",
      ),
    });
    assert.equal(tamperedRes.status, "INVALID");
    assert.equal(auditEvents.length, 3);
  });
});
