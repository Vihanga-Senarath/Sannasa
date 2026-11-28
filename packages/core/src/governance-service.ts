import { randomUUID } from "node:crypto";

export type Role = "CLERK" | "REGISTRAR" | "GOVERNANCE_ADMIN";
export type TrustTier = "STATE" | "ACCREDITED" | "COMMUNITY";
export type BatchStatus = "DRAFT" | "APPROVED" | "ANCHORED";
export type CertificateStatus = "ACTIVE" | "REVOKED" | "EXPIRED";

export interface Actor {
  id: string;
  role: Role;
  institutionId: string;
}

export interface Institution {
  id: string;
  name: string;
  trustTier: TrustTier;
  allowedCredentialTypes: string[];
}

export interface DraftCredentialItem {
  subjectUuid: string;
  credentialType: string;
  payloadHash: string;
  idCommitment: string;
}

export interface IssuanceBatch {
  id: string;
  institutionId: string;
  items: DraftCredentialItem[];
  status: BatchStatus;
  createdBy: string;
  approvedBy?: string;
  merkleRoot?: string;
  cardanoTxHash?: string;
  midnightTxHash?: string;
  createdAt: string;
  anchoredAt?: string;
}

export interface Certificate {
  id: string;
  batchId: string;
  subjectUuid: string;
  institutionId: string;
  credentialType: string;
  payloadHash: string;
  idCommitment: string;
  status: CertificateStatus;
  revocationReason?: string;
  supersededByCertId?: string;
  issuedAt: string;
}

export interface AuditLogEntry {
  id: string;
  actorId: string;
  actorRole: Role;
  action: string;
  targetType: "INSTITUTION" | "BATCH" | "CERTIFICATE" | "AUDIT_LOG";
  targetId: string;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export class DomainError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "DomainError";
    this.code = code;
  }
}

export class IssuanceGovernanceService {
  private readonly institutions = new Map<string, Institution>();
  private readonly batches = new Map<string, IssuanceBatch>();
  private readonly certificates = new Map<string, Certificate>();
  private readonly auditLogs: AuditLogEntry[] = [];

  private appendAudit(
    actor: Actor,
    action: string,
    targetType: AuditLogEntry["targetType"],
    targetId: string,
    metadata: Record<string, unknown> = {},
  ): void {
    this.auditLogs.push(
      Object.freeze({
        id: randomUUID(),
        actorId: actor.id,
        actorRole: actor.role,
        action,
        targetType,
        targetId,
        metadata,
        createdAt: new Date().toISOString(),
      }),
    );
  }

  public getAuditLogs(): readonly AuditLogEntry[] {
    return this.auditLogs;
  }

  public tamperAuditLog(_logId: string): never {
    throw new DomainError("AUDIT_LOG_IMMUTABLE", "audit_logs is append-only");
  }

  public registerInstitution(inst: Institution): Institution {
    if (inst.trustTier === "COMMUNITY") {
      const forbiddenTier1 = inst.allowedCredentialTypes.filter((t) =>
        [
          "NATIONAL_EXAM_RESULT",
          "OFFICIAL_CHARTER",
          "PASSPORT_ATTESTATION",
        ].includes(t),
      );
      if (forbiddenTier1.length > 0) {
        throw new DomainError(
          "TIER_BOUNDARY_VIOLATION",
          "COMMUNITY issuers cannot be authorized for Tier 1 state credentials",
        );
      }
    }
    this.institutions.set(inst.id, {
      ...inst,
      allowedCredentialTypes: [...inst.allowedCredentialTypes],
    });
    return {
      ...inst,
      allowedCredentialTypes: [...inst.allowedCredentialTypes],
    };
  }

  public createDraftBatch(
    actor: Actor,
    input: { institutionId: string; items: DraftCredentialItem[] },
  ): IssuanceBatch {
    const batchId = randomUUID();

    if (
      !["CLERK", "REGISTRAR"].includes(actor.role) ||
      actor.institutionId !== input.institutionId
    ) {
      this.appendAudit(actor, "BATCH_CREATE_DENIED", "BATCH", batchId, {
        reason: "Unauthorized role or institution mismatch",
      });
      throw new DomainError(
        "FORBIDDEN",
        "Actor cannot create batch for this institution",
      );
    }

    const institution = this.institutions.get(input.institutionId);
    if (!institution) {
      throw new DomainError("NOT_FOUND", "Institution not found");
    }

    if (input.items.length === 0) {
      throw new DomainError(
        "INVALID_BATCH",
        "Batch must contain at least one item",
      );
    }

    for (const item of input.items) {
      if (!institution.allowedCredentialTypes.includes(item.credentialType)) {
        this.appendAudit(actor, "BATCH_CREATE_DENIED", "BATCH", batchId, {
          reason: "Credential type not permitted for institution trust tier",
          trustTier: institution.trustTier,
          credentialType: item.credentialType,
        });
        throw new DomainError(
          "TIER_BOUNDARY_VIOLATION",
          `Credential type ${item.credentialType} not allowed for ${institution.trustTier} tier`,
        );
      }
    }

    const batch: IssuanceBatch = {
      id: batchId,
      institutionId: input.institutionId,
      items: input.items.map((i) => ({ ...i })),
      status: "DRAFT",
      createdBy: actor.id,
      createdAt: new Date().toISOString(),
    };

    this.batches.set(batch.id, batch);
    this.appendAudit(actor, "BATCH_DRAFT_CREATED", "BATCH", batch.id, {
      itemCount: batch.items.length,
    });
    return { ...batch, items: batch.items.map((i) => ({ ...i })) };
  }

  public approveBatch(actor: Actor, batchId: string): IssuanceBatch {
    const batch = this.batches.get(batchId);
    if (!batch) {
      throw new DomainError("NOT_FOUND", "Batch not found");
    }

    if (
      actor.role !== "REGISTRAR" ||
      actor.institutionId !== batch.institutionId
    ) {
      this.appendAudit(actor, "BATCH_APPROVAL_DENIED", "BATCH", batchId, {
        reason: "Only institution REGISTRAR can approve batches",
      });
      throw new DomainError(
        "FORBIDDEN",
        "Only a REGISTRAR may approve a batch",
      );
    }

    if (batch.createdBy === actor.id) {
      this.appendAudit(actor, "SELF_APPROVAL_BLOCKED", "BATCH", batchId, {
        reason: "Maker cannot approve their own batch",
      });
      throw new DomainError(
        "SELF_APPROVAL_FORBIDDEN",
        "Self-approval is not permitted",
      );
    }

    if (batch.status !== "DRAFT") {
      this.appendAudit(actor, "INVALID_STATE_TRANSITION", "BATCH", batchId, {
        from: batch.status,
        to: "APPROVED",
      });
      throw new DomainError(
        "INVALID_TRANSITION",
        `Cannot transition batch from ${batch.status} to APPROVED`,
      );
    }

    batch.status = "APPROVED";
    batch.approvedBy = actor.id;
    this.appendAudit(actor, "BATCH_APPROVED", "BATCH", batch.id, {
      approvedBy: actor.id,
    });

    return { ...batch, items: batch.items.map((i) => ({ ...i })) };
  }

  public anchorBatch(
    actor: Actor,
    batchId: string,
    anchor: {
      merkleRoot: string;
      cardanoTxHash: string;
      midnightTxHash?: string;
    },
  ): { batch: IssuanceBatch; certificates: Certificate[] } {
    const batch = this.batches.get(batchId);
    if (!batch) {
      throw new DomainError("NOT_FOUND", "Batch not found");
    }

    if (
      actor.role !== "REGISTRAR" ||
      actor.institutionId !== batch.institutionId
    ) {
      this.appendAudit(actor, "BATCH_ANCHOR_DENIED", "BATCH", batchId, {
        reason: "Only institution REGISTRAR can anchor batches",
      });
      throw new DomainError("FORBIDDEN", "Only a REGISTRAR may anchor a batch");
    }

    if (batch.status !== "APPROVED") {
      this.appendAudit(actor, "INVALID_STATE_TRANSITION", "BATCH", batchId, {
        from: batch.status,
        to: "ANCHORED",
      });
      throw new DomainError(
        "INVALID_TRANSITION",
        `Batch must be APPROVED before ANCHORED (current: ${batch.status})`,
      );
    }

    batch.status = "ANCHORED";
    batch.merkleRoot = anchor.merkleRoot;
    batch.cardanoTxHash = anchor.cardanoTxHash;
    batch.midnightTxHash = anchor.midnightTxHash;
    batch.anchoredAt = new Date().toISOString();

    const issuedCerts: Certificate[] = batch.items.map((item) => {
      const cert: Certificate = {
        id: randomUUID(),
        batchId: batch.id,
        subjectUuid: item.subjectUuid,
        institutionId: batch.institutionId,
        credentialType: item.credentialType,
        payloadHash: item.payloadHash,
        idCommitment: item.idCommitment,
        status: "ACTIVE",
        issuedAt: batch.anchoredAt!,
      };
      this.certificates.set(cert.id, cert);
      return { ...cert };
    });

    this.appendAudit(actor, "BATCH_ANCHORED", "BATCH", batch.id, {
      cardanoTxHash: anchor.cardanoTxHash,
      midnightTxHash: anchor.midnightTxHash,
      certificateIds: issuedCerts.map((c) => c.id),
    });

    return {
      batch: { ...batch, items: batch.items.map((i) => ({ ...i })) },
      certificates: issuedCerts,
    };
  }

  public mutateCertificateInPlace(
    actor: Actor,
    certId: string,
    _patch: Partial<
      Pick<
        Certificate,
        "payloadHash" | "idCommitment" | "credentialType" | "subjectUuid"
      >
    >,
  ): never {
    this.appendAudit(actor, "CERT_MUTATION_BLOCKED", "CERTIFICATE", certId, {
      reason: "Issued certificates are immutable; use revoke and re-issue",
    });
    throw new DomainError(
      "CERTIFICATE_IMMUTABLE",
      "In-place mutation of issued certificates is prohibited",
    );
  }

  public revokeCertificate(
    actor: Actor,
    certId: string,
    reason: string,
  ): Certificate {
    const cert = this.certificates.get(certId);
    if (!cert) {
      throw new DomainError("NOT_FOUND", "Certificate not found");
    }

    if (
      actor.role !== "REGISTRAR" ||
      actor.institutionId !== cert.institutionId
    ) {
      this.appendAudit(actor, "CERT_REVOKE_DENIED", "CERTIFICATE", certId, {
        reason: "Only institution REGISTRAR can revoke certificates",
      });
      throw new DomainError(
        "FORBIDDEN",
        "Only a REGISTRAR may revoke certificates",
      );
    }

    if (!reason.trim()) {
      throw new DomainError(
        "REVOCATION_REASON_REQUIRED",
        "A non-empty revocation reason is required",
      );
    }

    if (cert.status !== "ACTIVE") {
      this.appendAudit(actor, "CERT_REVOKE_DENIED", "CERTIFICATE", certId, {
        reason: `Cannot revoke certificate in ${cert.status} state`,
      });
      throw new DomainError(
        "INVALID_STATE",
        `Certificate in ${cert.status} state cannot be revoked`,
      );
    }

    cert.status = "REVOKED";
    cert.revocationReason = reason;

    this.appendAudit(actor, "CERTIFICATE_REVOKED", "CERTIFICATE", cert.id, {
      revocationReason: reason,
    });

    return { ...cert };
  }

  public revokeAndReissueCertificate(
    actor: Actor,
    originalCertId: string,
    params: {
      revocationReason: string;
      replacementPayloadHash: string;
      replacementIdCommitment: string;
      cardanoTxHash: string;
    },
  ): { revokedCert: Certificate; replacementCert: Certificate } {
    const original = this.certificates.get(originalCertId);
    if (!original) {
      throw new DomainError("NOT_FOUND", "Original certificate not found");
    }

    this.revokeCertificate(actor, originalCertId, params.revocationReason);

    const replacementCert: Certificate = {
      id: randomUUID(),
      batchId: original.batchId,
      subjectUuid: original.subjectUuid,
      institutionId: original.institutionId,
      credentialType: original.credentialType,
      payloadHash: params.replacementPayloadHash,
      idCommitment: params.replacementIdCommitment,
      status: "ACTIVE",
      issuedAt: new Date().toISOString(),
    };

    const storedOriginal = this.certificates.get(originalCertId)!;
    storedOriginal.supersededByCertId = replacementCert.id;
    this.certificates.set(replacementCert.id, replacementCert);

    this.appendAudit(
      actor,
      "CERTIFICATE_REISSUED",
      "CERTIFICATE",
      replacementCert.id,
      {
        supersedesCertId: originalCertId,
        cardanoTxHash: params.cardanoTxHash,
      },
    );

    return {
      revokedCert: { ...storedOriginal },
      replacementCert: { ...replacementCert },
    };
  }

  public getCertificate(certId: string): Certificate {
    const cert = this.certificates.get(certId);
    if (!cert) {
      throw new DomainError("NOT_FOUND", "Certificate not found");
    }
    return { ...cert };
  }
}
