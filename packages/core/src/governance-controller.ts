import {
  DomainError,
  type Actor,
  type Certificate,
  type DraftCredentialItem,
  type Institution,
  type IssuanceBatch,
  IssuanceGovernanceService,
} from "./governance-service.js";
import type { PostgresGovernanceRepository } from "./governance-persistence.js";

export interface HttpResult {
  status: number;
  body: Record<string, unknown>;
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
    institution?: Institution,
    batch?: IssuanceBatch,
    certificates?: Certificate[],
  ): Promise<void> {
    if (!this.repo) return;

    if (institution) {
      await this.repo.upsertInstitution(institution);
    }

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

  async handleRegisterInstitution(input: Institution): Promise<HttpResult> {
    try {
      const created = this.service.registerInstitution(input);
      await this.sync(created);
      return { status: 201, body: { institution: created } };
    } catch (err) {
      await this.sync();
      return this.mapError(err);
    }
  }

  async handleCreateDraftBatch(
    actor: Actor,
    payload: { institutionId: string; items: DraftCredentialItem[] },
  ): Promise<HttpResult> {
    try {
      const batch = this.service.createDraftBatch(actor, payload);
      await this.sync(undefined, batch);
      return { status: 201, body: { batch } };
    } catch (err) {
      await this.sync();
      return this.mapError(err);
    }
  }

  async handleApproveBatch(actor: Actor, batchId: string): Promise<HttpResult> {
    try {
      const batch = this.service.approveBatch(actor, batchId);
      await this.sync(undefined, batch);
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
      await this.sync(undefined, result.batch, result.certificates);
      return {
        status: 200,
        body: { batch: result.batch, certificates: result.certificates },
      };
    } catch (err) {
      await this.sync();
      return this.mapError(err);
    }
  }

  async handleRevokeCertificate(
    actor: Actor,
    certificateId: string,
    reason: string,
  ): Promise<HttpResult> {
    try {
      const cert = this.service.revokeCertificate(actor, certificateId, reason);
      await this.sync(undefined, undefined, [cert]);
      return { status: 200, body: { certificate: cert } };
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
      await this.sync(undefined, undefined, [
        result.revokedCert,
        result.replacementCert,
      ]);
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
