import {
  DomainError,
  type Actor,
  type AuditLogEntry,
  type Certificate,
  type DraftCredentialItem,
  type Institution,
  type IssuanceBatch,
  IssuanceGovernanceService,
} from "./governance-service.js";

export interface QueryResultRow {
  [column: string]: unknown;
}

export interface SqlClient {
  query<T extends QueryResultRow = QueryResultRow>(
    sql: string,
    params?: unknown[],
  ): Promise<{ rows: T[] }>;
}

export interface HttpResult {
  status: number;
  body: Record<string, unknown>;
}

export class PostgresGovernanceRepository {
  constructor(private readonly db: SqlClient) {}

  async upsertInstitution(inst: Institution): Promise<void> {
    await this.db.query(
      `INSERT INTO institutions (id, name, trust_tier, allowed_credential_types)
       VALUES ($1, $2, $3, $4::jsonb)
       ON CONFLICT (id) DO UPDATE
       SET name = EXCLUDED.name,
           trust_tier = EXCLUDED.trust_tier,
           allowed_credential_types = EXCLUDED.allowed_credential_types`,
      [
        inst.id,
        inst.name,
        inst.trustTier,
        JSON.stringify(inst.allowedCredentialTypes),
      ],
    );
  }

  async upsertBatch(batch: IssuanceBatch): Promise<void> {
    await this.db.query(
      `INSERT INTO issuance_batches (
         id, institution_id, items, status, created_by, approved_by,
         merkle_root, cardano_tx_hash, midnight_tx_hash, created_at, anchored_at
       )
       VALUES ($1, $2, $3::jsonb, $4, $5, $6, $7, $8, $9, $10, $11)
       ON CONFLICT (id) DO UPDATE
       SET status = EXCLUDED.status,
           approved_by = EXCLUDED.approved_by,
           merkle_root = EXCLUDED.merkle_root,
           cardano_tx_hash = EXCLUDED.cardano_tx_hash,
           midnight_tx_hash = EXCLUDED.midnight_tx_hash,
           anchored_at = EXCLUDED.anchored_at`,
      [
        batch.id,
        batch.institutionId,
        JSON.stringify(batch.items),
        batch.status,
        batch.createdBy,
        batch.approvedBy ?? null,
        batch.merkleRoot ?? null,
        batch.cardanoTxHash ?? null,
        batch.midnightTxHash ?? null,
        batch.createdAt,
        batch.anchoredAt ?? null,
      ],
    );
  }

  async upsertCertificate(cert: Certificate): Promise<void> {
    await this.db.query(
      `INSERT INTO certificates (
         id, batch_id, subject_uuid, institution_id, credential_type,
         payload_hash, id_commitment, status, revocation_reason,
         superseded_by_cert_id, issued_at
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
       ON CONFLICT (id) DO UPDATE
       SET status = EXCLUDED.status,
           revocation_reason = EXCLUDED.revocation_reason,
           superseded_by_cert_id = EXCLUDED.superseded_by_cert_id`,
      [
        cert.id,
        cert.batchId,
        cert.subjectUuid,
        cert.institutionId,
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

  async appendAuditLog(entry: AuditLogEntry): Promise<void> {
    await this.db.query(
      `INSERT INTO audit_logs (
         id, actor_id, actor_role, action, target_type, target_id, metadata, created_at
       )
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

export class GovernanceApiController {
  private lastSyncedAuditCount = 0;

  constructor(
    private readonly service: IssuanceGovernanceService,
    private readonly repo?: PostgresGovernanceRepository,
  ) {}

  private mapError(err: unknown): HttpResult {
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
      body: {
        code: "INTERNAL_ERROR",
        error: err instanceof Error ? err.message : "Unknown error",
      },
    };
  }

  private async sync(
    batch?: IssuanceBatch,
    certificates?: Certificate[],
  ): Promise<void> {
    if (!this.repo) return;

    if (batch) {
      await this.repo.upsertBatch(batch);
    }

    if (certificates) {
      for (const cert of certificates) {
        await this.repo.upsertCertificate(cert);
      }
    }

    const allLogs = this.service.getAuditLogs();
    for (let i = this.lastSyncedAuditCount; i < allLogs.length; i++) {
      await this.repo.appendAuditLog(allLogs[i]);
    }
    this.lastSyncedAuditCount = allLogs.length;
  }

  async handleCreateDraftBatch(
    actor: Actor,
    payload: { institutionId: string; items: DraftCredentialItem[] },
  ): Promise<HttpResult> {
    try {
      const batch = this.service.createDraftBatch(actor, payload);
      await this.sync(batch);
      return { status: 201, body: { batch } };
    } catch (err) {
      await this.sync();
      return this.mapError(err);
    }
  }

  async handleApproveBatch(actor: Actor, batchId: string): Promise<HttpResult> {
    try {
      const batch = this.service.approveBatch(actor, batchId);
      await this.sync(batch);
      return { status: 200, body: { batch } };
    } catch (err) {
      await this.sync();
      return this.mapError(err);
    }
  }

  async handleAnchorBatch(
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
      return {
        status: 200,
        body: { batch: result.batch, certificates: result.certificates },
      };
    } catch (err) {
      await this.sync();
      return this.mapError(err);
    }
  }

  async handleRevokeAndReissue(
    actor: Actor,
    originalCertId: string,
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
        originalCertId,
        params,
      );
      await this.sync(undefined, [result.revokedCert, result.replacementCert]);
      return {
        status: 200,
        body: {
          revokedCert: result.revokedCert,
          replacementCert: result.replacementCert,
        },
      };
    } catch (err) {
      await this.sync();
      return this.mapError(err);
    }
  }
}
