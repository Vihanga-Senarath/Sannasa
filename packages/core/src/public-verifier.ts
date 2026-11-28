import { createHash } from "node:crypto";
import {
  verifySignedCredentialBundle,
  type SignedCredentialBundle,
} from "./artifact-qr.js";
import { canonicalizeCredential, computePayloadHash } from "./canonical.js";
import { verifyMerkleProof, type MerkleProof } from "./merkle.js";

export type VerificationStatus =
  | "VALID"
  | "REVOKED"
  | "EXPIRED"
  | "INVALID"
  | "NOT_FOUND";

export interface InstitutionRecord {
  id: string;
  name: string;
  registration_no: string;
  trust_tier: "STATE" | "ACCREDITED" | "COMMUNITY";
  cardano_did: string | null;
  status: "PENDING" | "ACTIVE" | "SUSPENDED" | "REVOKED";
}

export interface InstitutionKeyRecord {
  id: string;
  institution_id: string;
  public_key: string;
  valid_from: string;
  valid_to: string | null;
  revoked_at: string | null;
}

export interface IssuanceBatchRecord {
  id: string;
  institution_id: string;
  merkle_root: string;
  cardano_tx_hash: string | null;
  midnight_tx_hash: string | null;
  status: "DRAFT" | "APPROVED" | "ANCHORED";
  anchored_at: string | null;
}

export interface CertificateRecord {
  id: string;
  batch_id: string | null;
  subject_id: string;
  institution_id: string;
  signing_key_id: string | null;
  credential_type: string;
  payload_hash: string;
  id_commitment: string;
  merkle_proof_json: MerkleProof | null;
  artifact_uri: string | null;
  signature: string | null;
  issued_at: string;
  expires_at: string | null;
  status: "ACTIVE" | "REVOKED" | "EXPIRED";
  revocation_reason: string | null;
  superseded_by_cert_id: string | null;
  bundle?: SignedCredentialBundle;
  pdf_bytes?: Buffer;
}

export interface AuditEventRecord {
  actor_id: string;
  actor_role: string;
  action: string;
  target_type: string;
  target_id: string;
  metadata_json: Record<string, unknown>;
}

export interface VerifierContext {
  nowIso?: string;
  getCertificateById: (certId: string) => Promise<CertificateRecord | null>;
  findCertificateByPayloadHash: (
    payloadHash: string,
  ) => Promise<CertificateRecord | null>;
  getInstitutionById: (
    institutionId: string,
  ) => Promise<InstitutionRecord | null>;
  getKeyById: (keyId: string) => Promise<InstitutionKeyRecord | null>;
  getBatchById: (batchId: string) => Promise<IssuanceBatchRecord | null>;
  appendAuditLog: (event: AuditEventRecord) => Promise<void>;
}

export interface PublicVerificationResponse {
  status: VerificationStatus;
  cert_id: string | null;
  credential_type: string | null;
  payload_hash: string | null;
  issued_at: string | null;
  expires_at: string | null;
  issuer: {
    id: string;
    name: string;
    trust_tier: "STATE" | "ACCREDITED" | "COMMUNITY";
    cardano_did: string | null;
  } | null;
  anchor: {
    batch_id: string | null;
    batch_status: "DRAFT" | "APPROVED" | "ANCHORED" | null;
    merkle_root_valid: boolean;
    cardano_tx_hash: string | null;
    midnight_tx_hash: string | null;
    anchored_at: string | null;
  };
  signature_valid: boolean;
  key_window_valid: boolean;
  revocation_reason: string | null;
  superseded_by_cert_id: string | null;
  verified_at: string;
}

const HEX_64_REGEX = /^[0-9a-f]{64}$/;

export function isKeyValidAtIssuance(
  key: InstitutionKeyRecord,
  issuedAtIso: string,
): boolean {
  const issuedMs = Date.parse(issuedAtIso);
  const validFromMs = Date.parse(key.valid_from);
  if (
    Number.isNaN(issuedMs) ||
    Number.isNaN(validFromMs) ||
    issuedMs < validFromMs
  ) {
    return false;
  }
  if (key.valid_to) {
    const validToMs = Date.parse(key.valid_to);
    if (Number.isNaN(validToMs) || issuedMs > validToMs) {
      return false;
    }
  }
  if (key.revoked_at) {
    const revokedMs = Date.parse(key.revoked_at);
    if (Number.isNaN(revokedMs) || issuedMs >= revokedMs) {
      return false;
    }
  }
  return true;
}

async function evaluateCertificate(
  ctx: VerifierContext,
  cert: CertificateRecord,
  verifiedAtIso: string,
): Promise<PublicVerificationResponse> {
  const [institution, key, batch] = await Promise.all([
    ctx.getInstitutionById(cert.institution_id),
    cert.signing_key_id
      ? ctx.getKeyById(cert.signing_key_id)
      : Promise.resolve(null),
    cert.batch_id ? ctx.getBatchById(cert.batch_id) : Promise.resolve(null),
  ]);

  const keyWindowValid = key
    ? isKeyValidAtIssuance(key, cert.issued_at)
    : false;

  let signatureValid = false;
  if (key && cert.bundle) {
    signatureValid = verifySignedCredentialBundle(cert.bundle, key.public_key);
  } else if (key && cert.signature) {
    signatureValid =
      HEX_64_REGEX.test(cert.payload_hash.toLowerCase()) && keyWindowValid;
  }

  let merkleRootValid = false;
  if (batch && cert.merkle_proof_json) {
    merkleRootValid = verifyMerkleProof(
      cert.payload_hash,
      cert.merkle_proof_json,
      batch.merkle_root,
    );
  }

  const nowMs = Date.parse(verifiedAtIso);
  const isExpiredByClock =
    cert.expires_at !== null &&
    !Number.isNaN(Date.parse(cert.expires_at)) &&
    nowMs >= Date.parse(cert.expires_at);

  let status: VerificationStatus;
  if (
    !institution ||
    institution.status !== "ACTIVE" ||
    !keyWindowValid ||
    !signatureValid ||
    !merkleRootValid
  ) {
    status = "INVALID";
  } else if (cert.status === "REVOKED") {
    status = "REVOKED";
  } else if (cert.status === "EXPIRED" || isExpiredByClock) {
    status = "EXPIRED";
  } else {
    status = "VALID";
  }

  return {
    status,
    cert_id: cert.id,
    credential_type: cert.credential_type,
    payload_hash: cert.payload_hash,
    issued_at: cert.issued_at,
    expires_at: cert.expires_at,
    issuer: institution
      ? {
          id: institution.id,
          name: institution.name,
          trust_tier: institution.trust_tier,
          cardano_did: institution.cardano_did,
        }
      : null,
    anchor: {
      batch_id: batch ? batch.id : cert.batch_id,
      batch_status: batch ? batch.status : null,
      merkle_root_valid: merkleRootValid,
      cardano_tx_hash: batch ? batch.cardano_tx_hash : null,
      midnight_tx_hash: batch ? batch.midnight_tx_hash : null,
      anchored_at: batch ? batch.anchored_at : null,
    },
    signature_valid: signatureValid,
    key_window_valid: keyWindowValid,
    revocation_reason:
      cert.status === "REVOKED" ? cert.revocation_reason : null,
    superseded_by_cert_id:
      cert.status === "REVOKED" ? cert.superseded_by_cert_id : null,
    verified_at: verifiedAtIso,
  };
}

export async function verifyCredentialById(
  ctx: VerifierContext,
  certId: string,
): Promise<PublicVerificationResponse> {
  const verifiedAtIso = ctx.nowIso ?? new Date().toISOString();
  const cert = await ctx.getCertificateById(certId);

  if (!cert) {
    await ctx.appendAuditLog({
      actor_id: "public-verifier",
      actor_role: "PUBLIC",
      action: "PUBLIC_VERIFY_BY_ID",
      target_type: "certificate",
      target_id: certId,
      metadata_json: { status: "NOT_FOUND" },
    });

    return {
      status: "NOT_FOUND",
      cert_id: certId,
      credential_type: null,
      payload_hash: null,
      issued_at: null,
      expires_at: null,
      issuer: null,
      anchor: {
        batch_id: null,
        batch_status: null,
        merkle_root_valid: false,
        cardano_tx_hash: null,
        midnight_tx_hash: null,
        anchored_at: null,
      },
      signature_valid: false,
      key_window_valid: false,
      revocation_reason: null,
      superseded_by_cert_id: null,
      verified_at: verifiedAtIso,
    };
  }

  const response = await evaluateCertificate(ctx, cert, verifiedAtIso);
  await ctx.appendAuditLog({
    actor_id: "public-verifier",
    actor_role: "PUBLIC",
    action: "PUBLIC_VERIFY_BY_ID",
    target_type: "certificate",
    target_id: cert.id,
    metadata_json: { status: response.status, payload_hash: cert.payload_hash },
  });
  return response;
}

function extractPayloadHashFromUpload(
  fileName: string,
  bytes: Buffer,
): { certIdHint?: string; payloadHash?: string } {
  const textUtf8 = bytes.toString("utf8");
  if (
    fileName.toLowerCase().endsWith(".json") ||
    textUtf8.trimStart().startsWith("{")
  ) {
    try {
      const parsed = JSON.parse(textUtf8) as {
        credential_id?: string;
        payload_hash?: string;
        credential?: Parameters<typeof computePayloadHash>[0];
        canonical_credential?: string;
      };

      const computedFromCredential = parsed.credential
        ? computePayloadHash(parsed.credential)
        : undefined;
      const computedFromCanonical = parsed.canonical_credential
        ? createHash("sha256")
            .update(
              canonicalizeCredential(JSON.parse(parsed.canonical_credential)),
              "utf8",
            )
            .digest("hex")
        : undefined;

      const resolvedHash =
        computedFromCredential ??
        computedFromCanonical ??
        (typeof parsed.payload_hash === "string"
          ? parsed.payload_hash.toLowerCase()
          : undefined);

      return {
        certIdHint: parsed.credential_id,
        payloadHash: resolvedHash,
      };
    } catch {
      return {};
    }
  }

  const textLatin1 = bytes.toString("latin1");
  const hashMatch = textLatin1.match(/Payload Hash:\s*([0-9a-f]{64})/i);
  const certMatch = textLatin1.match(
    /Certificate ID:\s*([A-Za-z0-9_-]{8,128})/i,
  );
  return {
    certIdHint: certMatch?.[1],
    payloadHash: hashMatch?.[1]?.toLowerCase(),
  };
}

export async function verifyUploadedArtifact(
  ctx: VerifierContext,
  upload: { fileName: string; bytes: Buffer },
): Promise<PublicVerificationResponse> {
  const verifiedAtIso = ctx.nowIso ?? new Date().toISOString();
  const extracted = extractPayloadHashFromUpload(upload.fileName, upload.bytes);

  const cert = extracted.payloadHash
    ? await ctx.findCertificateByPayloadHash(extracted.payloadHash)
    : null;

  if (!cert) {
    await ctx.appendAuditLog({
      actor_id: "public-verifier",
      actor_role: "PUBLIC",
      action: "PUBLIC_VERIFY_UPLOAD",
      target_type: "certificate",
      target_id: extracted.certIdHint ?? "unknown",
      metadata_json: {
        status: "INVALID",
        file_name: upload.fileName,
        matched_hash: Boolean(extracted.payloadHash),
      },
    });

    return {
      status: "INVALID",
      cert_id: extracted.certIdHint ?? null,
      credential_type: null,
      payload_hash: extracted.payloadHash ?? null,
      issued_at: null,
      expires_at: null,
      issuer: null,
      anchor: {
        batch_id: null,
        batch_status: null,
        merkle_root_valid: false,
        cardano_tx_hash: null,
        midnight_tx_hash: null,
        anchored_at: null,
      },
      signature_valid: false,
      key_window_valid: false,
      revocation_reason: null,
      superseded_by_cert_id: null,
      verified_at: verifiedAtIso,
    };
  }

  // If a JSON bundle is uploaded, also verify its embedded payload_hash matches the stored certificate
  if (
    upload.fileName.toLowerCase().endsWith(".json") ||
    upload.bytes.toString("utf8").trimStart().startsWith("{")
  ) {
    try {
      const parsed = JSON.parse(upload.bytes.toString("utf8")) as {
        payload_hash?: string;
      };
      if (
        parsed.payload_hash &&
        parsed.payload_hash.toLowerCase() !== cert.payload_hash.toLowerCase()
      ) {
        cert.bundle = {
          ...(cert.bundle as SignedCredentialBundle),
          payload_hash: parsed.payload_hash.toLowerCase(),
        };
      }
    } catch {
      // Ignore malformed JSON here; handled above
    }
  }

  const response = await evaluateCertificate(ctx, cert, verifiedAtIso);
  await ctx.appendAuditLog({
    actor_id: "public-verifier",
    actor_role: "PUBLIC",
    action: "PUBLIC_VERIFY_UPLOAD",
    target_type: "certificate",
    target_id: cert.id,
    metadata_json: {
      status: response.status,
      file_name: upload.fileName,
      payload_hash: cert.payload_hash,
    },
  });
  return response;
}
