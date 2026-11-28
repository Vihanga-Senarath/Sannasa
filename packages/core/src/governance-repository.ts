import type {
  AuditLogEntry,
  Certificate,
  Institution,
  IssuanceBatch,
} from "./types.js";

export interface QueryResultRow {
  [column: string]: unknown;
}

export interface SqlClient {
  query<T extends QueryResultRow = QueryResultRow>(
    sql: string,
    params?: unknown[],
  ): Promise<{ rows: T[] }>;
  transaction?<T>(fn: (tx: SqlClient) => Promise<T>): Promise<T>;
}

export class PostgresGovernanceRepository {
  constructor(private readonly db: SqlClient) {}

  async runInTransaction<T>(
    fn: (repo: PostgresGovernanceRepository) => Promise<T>,
  ): Promise<T> {
    if (typeof this.db.transaction === "function") {
      return this.db.transaction(async (txClient) =>
        fn(new PostgresGovernanceRepository(txClient)),
      );
    }
    return fn(this);
  }

  async upsertInstitution(inst: Institution): Promise<void> {
    await this.db.query(
      `INSERT INTO institutions (id, name, trust_tier, active)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (id) DO UPDATE
       SET name = EXCLUDED.name,
           trust_tier = EXCLUDED.trust_tier,
           active = EXCLUDED.active`,
      [inst.id, inst.name, inst.trustTier, inst.active],
    );
  }

  async upsertBatch(batch: IssuanceBatch): Promise<void> {
    await this.db.query(
      `INSERT INTO issuance_batches (
         id, institution_id, batch_code, status, created_by, approved_by,
         anchored_by, anchor_tx_hash, merkle_root, item_count,
         created_at, approved_at, anchored_at
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
       ON CONFLICT (id) DO UPDATE
       SET status = EXCLUDED.status,
           approved_by = EXCLUDED.approved_by,
           anchored_by = EXCLUDED.anchored_by,
           anchor_tx_hash = EXCLUDED.anchor_tx_hash,
           merkle_root = EXCLUDED.merkle_root,
           item_count = EXCLUDED.item_count,
           approved_at = EXCLUDED.approved_at,
           anchored_at = EXCLUDED.anchored_at`,
      [
        batch.id,
        batch.institutionId,
        batch.batchCode,
        batch.status,
        batch.createdBy,
        batch.approvedBy ?? null,
        batch.anchoredBy ?? null,
        batch.anchorTxHash ?? null,
        batch.merkleRoot ?? null,
        batch.itemCount,
        batch.createdAt,
        batch.approvedAt ?? null,
        batch.anchoredAt ?? null,
      ],
    );
  }

  async upsertCertificate(cert: Certificate): Promise<void> {
    await this.db.query(
      `INSERT INTO certificates (
         id, batch_id, institution_id, subject_uuid, id_commitment,
         credential_type, payload_hash, status, issued_at, revoked_at,
         revocation_reason, superseded_by_cert_id, supersedes_cert_id
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
       ON CONFLICT (id) DO UPDATE
       SET status = EXCLUDED.status,
           revoked_at = EXCLUDED.revoked_at,
           revocation_reason = EXCLUDED.revocation_reason,
           superseded_by_cert_id = EXCLUDED.superseded_by_cert_id`,
      [
        cert.id,
        cert.batchId,
        cert.institutionId,
        cert.subjectUuid,
        cert.idCommitment,
        cert.credentialType,
        cert.payloadHash,
        cert.status,
        cert.issuedAt,
        cert.revokedAt ?? null,
        cert.revocationReason ?? null,
        cert.supersededByCertId ?? null,
        cert.supersedesCertId ?? null,
      ],
    );
  }

  async appendAuditLog(entry: AuditLogEntry): Promise<void> {
    await this.db.query(
      `INSERT INTO audit_logs (
         id, occurred_at, actor_id, actor_role, action,
         target_type, target_id, outcome, reason, metadata
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)`,
      [
        entry.id,
        entry.timestamp,
        entry.actorId,
        entry.actorRole,
        entry.action,
        entry.targetType,
        entry.targetId,
        entry.outcome,
        entry.reason ?? null,
        entry.metadata ? JSON.stringify(entry.metadata) : null,
      ],
    );
  }

  async appendAuditLogs(entries: AuditLogEntry[]): Promise<void> {
    for (const entry of entries) {
      await this.appendAuditLog(entry);
    }
  }
}
