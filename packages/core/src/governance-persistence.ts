import {
  IssuanceGovernanceService,
  DomainError,
  type Actor,
  type AuditLogEntry,
  type Certificate,
  type DraftCredentialItem,
  type Institution,
  type IssuanceBatch,
} from "./governance-service.js";

export interface SqlClient {
  query(
    sql: string,
    params?: unknown[],
  ): Promise<{ rows: Record<string, unknown>[] }>;
}

export class PostgresGovernanceRepository {
  constructor(private readonly db: SqlClient) {}

  public async upsertInstitution(inst: Institution): Promise<void> {
    await this.db.query(
      `INSERT INTO institutions (id, name, registration_no, trust_tier, status)
       VALUES ($1, $2, $3, $4, 'ACTIVE')
       ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, trust_tier = EXCLUDED.trust_tier`,
      [inst.id, inst.name, `REG-${inst.id}`, inst.trustTier],
    );
  }

  public async saveBatch(batch: IssuanceBatch): Promise<void> {
    await this.db.query(
      `INSERT INTO issuance_batches
         (id, institution_id, merkle_root, cardano_tx_hash, midnight_tx_hash, status, created_by, approved_by, created_at, anchored_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
       ON CONFLICT (id) DO UPDATE SET
         status = EXCLUDED.status,
         approved_by = EXCLUDED.approved_by,
         merkle_root = EXCLUDED.merkle_root,
         cardano_tx_hash = EXCLUDED.cardano_tx_hash,
         midnight_tx_hash = EXCLUDED.midnight_tx_hash,
         anchored_at = EXCLUDED.anchored_at`,
      [
        batch.id,
        batch.institutionId,
        batch.merkleRoot ?? null,
        batch.cardanoTxHash ?? null,
        batch.midnightTxHash ?? null,
        batch.status,
        batch.createdBy,
        batch.approvedBy ?? null,
        batch.createdAt,
        batch.anchoredAt ?? null,
      ],
    );
  }

  public async saveCertificate(cert: Certificate): Promise<void> {
    await this.db.query(
      `INSERT INTO certificates
         (id, batch_id, subject_id, institution_id, signing_key_id, credential_type, payload_hash, id_commitment, status, revocation_reason, superseded_by_cert_id, issued_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
       ON CONFLICT (id) DO UPDATE SET
         status = EXCLUDED.status,
         revocation_reason = EXCLUDED.revocation_reason,
         superseded_by_cert_id = EXCLUDED.superseded_by_cert_id`,
      [
        cert.id,
        cert.batchId,
        cert.subjectUuid,
        cert.institutionId,
        "00000000-0000-0000-0000-000000000000",
        cert.credentialType,
        cert.payloadHash,
        cert.idCommitment,
        cert.status,
        cert.revocationReason ?? null,
        cert.supersededByCertId ?? null,
        cert.issuedAt,
      ],
    );
  }

  public async appendAuditLogs(
    entries: readonly AuditLogEntry[],
  ): Promise<void> {
    for (const entry of entries) {
      await this.db.query(
        `INSERT INTO audit_logs
           (id, actor_id, actor_role, action, target_type, target_id, metadata_json, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)
         ON CONFLICT (id) DO NOTHING`,
        [
          entry.id,
          entry.actorId,
          entry.actorRole,
          entry.action,
          entry.targetType,
          entry.targetId,
          JSON.stringify(entry.metadata),
          entry.createdAt,
        ],
      );
    }
  }
}

export interface HttpResult<T = unknown> {
  status: number;
  body: T;
}

export function mapDomainErrorToHttp(
  err: unknown,
): HttpResult<{ error: string; code: string }> {
  if (err instanceof DomainError) {
    const statusMap: Record<string, number> = {
      FORBIDDEN: 403,
      SELF_APPROVAL_FORBIDDEN: 403,
      TIER_BOUNDARY_VIOLATION: 403,
      CERTIFICATE_IMMUTABLE: 409,
      AUDIT_LOG_IMMUTABLE: 409,
      INVALID_TRANSITION: 409,
      INVALID_STATE: 409,
      NOT_FOUND: 404,
      INVALID_BATCH: 400,
      REVOCATION_REASON_REQUIRED: 400,
    };
    return {
      status: statusMap[err.code] ?? 400,
      body: { code: err.code, error: err.message },
    };
  }
  return {
    status: 500,
    body: { code: "INTERNAL_ERROR", error: "Unexpected error" },
  };
}

export class GovernanceApiController {
  constructor(
    private readonly service: IssuanceGovernanceService,
    private readonly repo?: PostgresGovernanceRepository,
  ) {}

  private async sync(
    batch?: IssuanceBatch,
    certs: Certificate[] = [],
  ): Promise<void> {
    if (!this.repo) return;
    if (batch) await this.repo.saveBatch(batch);
    for (const cert of certs) {
      await this.repo.saveCertificate(cert);
    }
    await this.repo.appendAuditLogs(this.service.getAuditLogs());
  }

  public async handleCreateDraftBatch(
    actor: Actor,
    payload: { institutionId: string; items: DraftCredentialItem[] },
  ): Promise<HttpResult> {
    try {
      const batch = this.service.createDraftBatch(actor, payload);
      await this.sync(batch);
      return { status: 201, body: batch };
    } catch (err) {
      await this.sync();
      return mapDomainErrorToHttp(err);
    }
  }

  public async handleApproveBatch(
    actor: Actor,
    batchId: string,
  ): Promise<HttpResult> {
    try {
      const batch = this.service.approveBatch(actor, batchId);
      await this.sync(batch);
      return { status: 200, body: batch };
    } catch (err) {
      await this.sync();
      return mapDomainErrorToHttp(err);
    }
  }

  public async handleAnchorBatch(
    actor: Actor,
    batchId: string,
    anchor: {
      merkleRoot: string;
      cardanoTxHash: string;
      midnightTxHash?: string;
    },
  ): Promise<HttpResult> {
    try {
      const result = this.service.anchorBatch(actor, batchId, anchor);
      await this.sync(result.batch, result.certificates);
      return { status: 200, body: result };
    } catch (err) {
      await this.sync();
      return mapDomainErrorToHttp(err);
    }
  }

  public async handleRevokeAndReissue(
    actor: Actor,
    certId: string,
    params: {
      revocationReason: string;
      replacementPayloadHash: string;
      replacementIdCommitment: string;
      cardanoTxHash: string;
    },
  ): Promise<HttpResult> {
    try {
      const result = this.service.revokeAndReissueCertificate(
        actor,
        certId,
        params,
      );
      await this.sync(undefined, [result.revokedCert, result.replacementCert]);
      return { status: 200, body: result };
    } catch (err) {
      await this.sync();
      return mapDomainErrorToHttp(err);
    }
  }
}
