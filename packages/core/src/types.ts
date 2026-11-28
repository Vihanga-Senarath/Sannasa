export type Role =
  | "CLERK"
  | "REGISTRAR"
  | "HOLDER"
  | "PUBLIC_VERIFIER"
  | "AUDITOR";
export type TrustTier = 0 | 1 | 2 | 3;
export type BatchStatus = "DRAFT" | "APPROVED" | "ANCHORED" | "REJECTED";
export type CertificateStatus = "ACTIVE" | "REVOKED" | "SUPERSEDED" | "EXPIRED";

export interface Actor {
  id: string;
  role: Role;
  institutionId?: string;
}

export interface Institution {
  id: string;
  name: string;
  trustTier: TrustTier;
  active: boolean;
}

export interface IssuanceBatch {
  id: string;
  institutionId: string;
  batchCode: string;
  status: BatchStatus;
  createdBy: string;
  approvedBy?: string;
  anchoredBy?: string;
  anchorTxHash?: string;
  merkleRoot?: string;
  itemCount: number;
  createdAt: string;
  approvedAt?: string;
  anchoredAt?: string;
}

export interface Certificate {
  id: string;
  batchId: string;
  institutionId: string;
  subjectUuid: string;
  idCommitment: string;
  credentialType: string;
  payloadHash: string;
  status: CertificateStatus;
  issuedAt: string;
  revokedAt?: string;
  revocationReason?: string;
  supersededByCertId?: string;
  supersedesCertId?: string;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  actorId: string;
  actorRole: Role;
  action: string;
  targetType: "INSTITUTION" | "BATCH" | "CERTIFICATE";
  targetId: string;
  outcome: "ALLOWED" | "BLOCKED";
  reason?: string;
  metadata?: Record<string, unknown>;
}

export type DomainErrorCode =
  | "FORBIDDEN_ROLE"
  | "MAKER_CHECKER_VIOLATION"
  | "INVALID_STATE_TRANSITION"
  | "TRUST_TIER_VIOLATION"
  | "NOT_FOUND"
  | "CONFLICT"
  | "VALIDATION_ERROR";

export class DomainError extends Error {
  public readonly code: DomainErrorCode;
  public readonly statusCode: number;

  constructor(code: DomainErrorCode, message: string, statusCode: number) {
    super(message);
    this.name = "DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface GovernanceSnapshot {
  institutions: Institution[];
  batches: IssuanceBatch[];
  certificates: Certificate[];
  auditLogs: AuditLogEntry[];
}
