import { createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import {
  canonicalizeCredential,
  computePayloadHash,
  type VerifiableCredentialPayload,
} from "./canonical.js";
import type { MerkleProof } from "./merkle.js";

export interface VerificationQrPayload {
  v: 1;
  cert_id: string;
  payload_hash: string;
  issuer_id: string;
  url: string;
}

export interface CredentialArtifactInput {
  credential: VerifiableCredentialPayload;
  payload_hash?: string;
  merkle_proof: MerkleProof;
  signing_key_id: string;
  private_key_pem: string;
  bucket?: string;
  holder_display_name?: string;
}

export interface SignedCredentialBundle {
  version: 1;
  credential_id: string;
  payload_hash: string;
  canonical_credential: string;
  credential: VerifiableCredentialPayload;
  merkle_proof: MerkleProof;
  signing_key_id: string;
  signature_algorithm: "Ed25519";
  signature_base64: string;
  qr: VerificationQrPayload;
  holder_display_name?: string;
}

export interface StoredArtifactResult {
  artifact_uri: string;
  pdf_uri: string;
  json_uri: string;
  pdf_sha256_uri_key: string;
}

export interface ObjectStoreEntry {
  contentType: string;
  data: Buffer;
}

const UUID_OR_ID_REGEX = /^[A-Za-z0-9_-]{8,128}$/;

export function buildVerificationUrl(certId: string): string {
  if (!UUID_OR_ID_REGEX.test(certId)) {
    throw new Error("Invalid certificate ID format");
  }
  return `https://verify.sannasa.lk/c/${certId}`;
}

export function buildVerificationQrPayload(params: {
  credential_id: string;
  payload_hash: string;
  issuer_id: string;
}): VerificationQrPayload {
  const url = buildVerificationUrl(params.credential_id);
  return {
    v: 1,
    cert_id: params.credential_id,
    payload_hash: params.payload_hash.toLowerCase(),
    issuer_id: params.issuer_id,
    url,
  };
}

export function buildSignedCredentialBundle(
  input: CredentialArtifactInput,
): SignedCredentialBundle {
  const canonicalCredential = canonicalizeCredential(input.credential);
  const computedHash = computePayloadHash(input.credential);
  const payloadHash = (input.payload_hash ?? computedHash).toLowerCase();

  if (payloadHash !== computedHash) {
    throw new Error(
      "Provided payload_hash does not match canonical credential hash",
    );
  }

  const privateKey = createPrivateKey(input.private_key_pem);
  const signature = sign(null, Buffer.from(payloadHash, "utf8"), privateKey);

  const qr = buildVerificationQrPayload({
    credential_id: input.credential.credential_id,
    payload_hash: payloadHash,
    issuer_id: input.credential.issuer.institution_id,
  });

  return {
    version: 1,
    credential_id: input.credential.credential_id,
    payload_hash: payloadHash,
    canonical_credential: canonicalCredential,
    credential: input.credential,
    merkle_proof: input.merkle_proof,
    signing_key_id: input.signing_key_id,
    signature_algorithm: "Ed25519",
    signature_base64: signature.toString("base64"),
    qr,
    ...(input.holder_display_name
      ? { holder_display_name: input.holder_display_name }
      : {}),
  };
}

export function verifySignedCredentialBundle(
  bundle: SignedCredentialBundle,
  publicKeyPem: string,
): boolean {
  try {
    const recomputedHash = computePayloadHash(bundle.credential);
    const canonicalMatch =
      bundle.canonical_credential === canonicalizeCredential(bundle.credential);
    if (
      !canonicalMatch ||
      bundle.payload_hash.toLowerCase() !== recomputedHash
    ) {
      return false;
    }

    const publicKey = createPublicKey(publicKeyPem);
    return verify(
      null,
      Buffer.from(bundle.payload_hash.toLowerCase(), "utf8"),
      publicKey,
      Buffer.from(bundle.signature_base64, "base64"),
    );
  } catch {
    return false;
  }
}

function escapePdfText(text: string): string {
  return text
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)")
    .replace(/[\r\n]+/g, " ");
}

export function renderCredentialPdfBuffer(
  bundle: SignedCredentialBundle,
): Buffer {
  const lines = [
    "SANNASA VERIFIABLE CREDENTIAL",
    `Certificate ID: ${bundle.credential_id}`,
    `Credential Type: ${bundle.credential.credential_type}`,
    ...(bundle.holder_display_name
      ? [`Holder: ${bundle.holder_display_name}`]
      : []),
    `Issuer ID: ${bundle.credential.issuer.institution_id}`,
    `Verify URL: ${bundle.qr.url}`,
    `Payload Hash: ${bundle.payload_hash}`,
    `QR Payload: ${JSON.stringify(bundle.qr)}`,
  ];

  const textOps = [
    "BT",
    "/F1 11 Tf",
    "50 740 Td",
    "16 TL",
    ...lines.map((line, idx) =>
      idx === 0
        ? `(${escapePdfText(line)}) Tj`
        : `T* (${escapePdfText(line)}) Tj`,
    ),
    "ET",
  ].join("\n");

  const streamBytes = Buffer.from(textOps, "latin1");
  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
    `4 0 obj\n<< /Length ${streamBytes.length} >>\nstream\n${textOps}\nendstream\nendobj\n`,
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
  ];

  let pdf = "%PDF-1.4\n";
  const offsets: number[] = [0];

  for (const obj of objects) {
    offsets.push(Buffer.byteLength(pdf, "latin1"));
    pdf += obj;
  }

  const xrefStart = Buffer.byteLength(pdf, "latin1");
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`;

  return Buffer.from(pdf, "latin1");
}

export function buildArtifactUris(
  bucket: string,
  credentialId: string,
): {
  pdf_uri: string;
  json_uri: string;
} {
  const cleanBucket = bucket.replace(/^\/+|\/+$/g, "");
  if (!cleanBucket) {
    throw new Error("Artifact bucket is required");
  }
  if (!UUID_OR_ID_REGEX.test(credentialId)) {
    throw new Error("Invalid certificate ID format");
  }
  return {
    pdf_uri: `s3://${cleanBucket}/certs/${credentialId}.pdf`,
    json_uri: `s3://${cleanBucket}/certs/${credentialId}.json`,
  };
}

export function storeArtifactInMemory(
  store: Map<string, ObjectStoreEntry>,
  params: {
    bucket: string;
    credential_id: string;
    jsonBundle: SignedCredentialBundle;
    pdfBuffer: Buffer;
  },
): StoredArtifactResult {
  const { pdf_uri, json_uri } = buildArtifactUris(
    params.bucket,
    params.credential_id,
  );
  store.set(json_uri, {
    contentType: "application/json",
    data: Buffer.from(JSON.stringify(params.jsonBundle, null, 2), "utf8"),
  });
  store.set(pdf_uri, {
    contentType: "application/pdf",
    data: params.pdfBuffer,
  });

  return {
    artifact_uri: pdf_uri,
    pdf_uri,
    json_uri,
    pdf_sha256_uri_key: pdf_uri,
  };
}
