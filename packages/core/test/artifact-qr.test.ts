import assert from "node:assert/strict";
import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  verify,
} from "node:crypto";
import { describe, it } from "node:test";
import {
  buildSignedCredentialBundle,
  buildVerificationQrPayload,
  buildVerificationUrl,
  renderCredentialPdfBuffer,
  storeArtifactInMemory,
  verifySignedCredentialBundle,
  type CredentialArtifactInput,
} from "../src/artifact-qr.js";
import {
  canonicalizeCredential,
  computePayloadHash,
  type VerifiableCredentialPayload,
} from "../src/canonical.js";
import { buildMerkleTree, generateMerkleProof } from "../src/merkle.js";

const SAMPLE_PAYLOAD: VerifiableCredentialPayload = {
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

describe("Signed PDF/JSON + QR payload generation & artifact storage", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey
    .export({ type: "pkcs8", format: "pem" })
    .toString();
  const publicPem = publicKey
    .export({ type: "spki", format: "pem" })
    .toString();

  const payloadHash = computePayloadHash(SAMPLE_PAYLOAD);
  const tree = buildMerkleTree([payloadHash]);
  const merkleProof = generateMerkleProof(tree, 0);

  const artifactInput: CredentialArtifactInput = {
    credential: SAMPLE_PAYLOAD,
    payload_hash: payloadHash,
    merkle_proof: merkleProof,
    signing_key_id: "33333333-3333-4333-8333-333333333333",
    private_key_pem: privatePem,
    bucket: "sannasa-artifacts",
    holder_display_name: "Nimal Perera",
  };

  it("builds the verify.sannasa.lk/c/<cert_id> URL and non-PII QR payload", () => {
    const url = buildVerificationUrl(SAMPLE_PAYLOAD.credential_id);
    assert.equal(
      url,
      `https://verify.sannasa.lk/c/${SAMPLE_PAYLOAD.credential_id}`,
    );

    const qr = buildVerificationQrPayload({
      credential_id: SAMPLE_PAYLOAD.credential_id,
      payload_hash: payloadHash,
      issuer_id: SAMPLE_PAYLOAD.issuer.institution_id,
    });

    assert.equal(qr.url, url);
    assert.equal(qr.cert_id, SAMPLE_PAYLOAD.credential_id);
    assert.equal(qr.payload_hash, payloadHash);
    const serialized = JSON.stringify(qr);
    assert.doesNotMatch(serialized, /nic|passport|salt|subject_uuid/i);
  });

  it("signs canonical credential JSON and verifies valid vs. tampered bundles", () => {
    const bundle = buildSignedCredentialBundle(artifactInput);
    assert.equal(bundle.payload_hash, payloadHash);
    assert.equal(
      bundle.canonical_credential,
      canonicalizeCredential(SAMPLE_PAYLOAD),
    );
    assert.equal(bundle.signing_key_id, artifactInput.signing_key_id);
    assert.equal(
      bundle.qr.url,
      `https://verify.sannasa.lk/c/${SAMPLE_PAYLOAD.credential_id}`,
    );

    assert.equal(verifySignedCredentialBundle(bundle, publicPem), true);

    const tamperedBundle = {
      ...bundle,
      payload_hash: "0".repeat(64),
    };
    assert.equal(
      verifySignedCredentialBundle(tamperedBundle, publicPem),
      false,
    );

    const otherKey = generateKeyPairSync("ed25519")
      .publicKey.export({ type: "spki", format: "pem" })
      .toString();
    assert.equal(verifySignedCredentialBundle(bundle, otherKey), false);
    assert.equal(
      verify(
        null,
        Buffer.from(bundle.payload_hash, "utf8"),
        createPublicKey(publicPem),
        Buffer.from(bundle.signature_base64, "base64"),
      ),
      true,
    );
    void createPrivateKey;
  });

  it("renders a valid PDF containing the verification URL and payload_hash without raw PII", () => {
    const bundle = buildSignedCredentialBundle(artifactInput);
    const pdfBuffer = renderCredentialPdfBuffer(bundle);
    const pdfText = pdfBuffer.toString("latin1");

    assert.ok(pdfBuffer.byteLength > 100);
    assert.ok(pdfText.startsWith("%PDF-1.4"));
    assert.ok(
      pdfText.includes(
        `https://verify.sannasa.lk/c/${SAMPLE_PAYLOAD.credential_id}`,
      ),
    );
    assert.ok(pdfText.includes(payloadHash));
    assert.doesNotMatch(
      pdfText,
      /id_commitment|subject_uuid|salt|nic|passport/i,
    );
  });

  it("stores JSON and PDF artifacts under deterministic S3/MinIO artifact URIs", () => {
    const bundle = buildSignedCredentialBundle(artifactInput);
    const pdfBuffer = renderCredentialPdfBuffer(bundle);
    const store = new Map<string, { contentType: string; data: Buffer }>();

    const stored = storeArtifactInMemory(store, {
      bucket: "sannasa-artifacts",
      credential_id: SAMPLE_PAYLOAD.credential_id,
      jsonBundle: bundle,
      pdfBuffer,
    });

    assert.equal(
      stored.json_uri,
      `s3://sannasa-artifacts/certs/${SAMPLE_PAYLOAD.credential_id}.json`,
    );
    assert.equal(
      stored.pdf_uri,
      `s3://sannasa-artifacts/certs/${SAMPLE_PAYLOAD.credential_id}.pdf`,
    );
    assert.equal(stored.artifact_uri, stored.pdf_uri);
    assert.equal(store.has(stored.json_uri), true);
    assert.equal(store.has(stored.pdf_uri), true);
  });
});
