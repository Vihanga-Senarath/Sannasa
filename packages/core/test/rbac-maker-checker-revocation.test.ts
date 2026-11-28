import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import {
  IssuanceGovernanceService,
  DomainError,
  type Actor,
  type Institution,
  type IssuanceBatch,
  type Certificate,
  type AuditLogEntry,
} from "../src/governance-service.js";

describe("RBAC, Maker-Checker Batch State Machine & Revocation Invariants", () => {
  let service: IssuanceGovernanceService;
  let stateInstitution: Institution;
  let communityInstitution: Institution;
  let clerkState: Actor;
  let registrarState: Actor;
  let clerkCommunity: Actor;
  let registrarCommunity: Actor;

  beforeEach(() => {
    service = new IssuanceGovernanceService();

    stateInstitution = service.registerInstitution({
      id: "inst-state-1",
      name: "Department of Examinations",
      trustTier: "STATE",
      allowedCredentialTypes: ["NATIONAL_EXAM_RESULT", "OFFICIAL_CHARTER"],
    });

    communityInstitution = service.registerInstitution({
      id: "inst-comm-1",
      name: "Colombo Tech Guild",
      trustTier: "COMMUNITY",
      allowedCredentialTypes: ["WORKSHOP_BADGE", "MEMBERSHIP_CERT"],
    });

    clerkState = {
      id: "actor-clerk-1",
      role: "CLERK",
      institutionId: stateInstitution.id,
    };
    registrarState = {
      id: "actor-reg-1",
      role: "REGISTRAR",
      institutionId: stateInstitution.id,
    };
    clerkCommunity = {
      id: "actor-clerk-2",
      role: "CLERK",
      institutionId: communityInstitution.id,
    };
    registrarCommunity = {
      id: "actor-reg-2",
      role: "REGISTRAR",
      institutionId: communityInstitution.id,
    };
  });

  it("enforces Tier 1 vs Tier 2 issuer rules and blocks tier escalation", () => {
    assert.throws(
      () =>
        service.createDraftBatch(clerkCommunity, {
          institutionId: communityInstitution.id,
          items: [
            {
              subjectUuid: "subj-101",
              credentialType: "NATIONAL_EXAM_RESULT",
              payloadHash: "sha256:abc",
              idCommitment: "commit:101",
            },
          ],
        }),
      DomainError,
    );

    const audits = service.getAuditLogs();
    assert.equal(
      audits.some((a: AuditLogEntry) => a.action === "BATCH_CREATE_DENIED"),
      true,
    );
  });

  it("supports valid Tier 2 (COMMUNITY) batch drafting, approval, and anchoring across institutions", () => {
    const draft = service.createDraftBatch(clerkCommunity, {
      institutionId: communityInstitution.id,
      items: [
        {
          subjectUuid: "subj-comm-1",
          credentialType: "WORKSHOP_BADGE",
          payloadHash: "sha256:comm-1",
          idCommitment: "commit:comm-1",
        },
      ],
    });

    assert.throws(
      () => service.approveBatch(registrarState, draft.id),
      DomainError,
    );

    assert.throws(
      () => service.approveBatch(clerkCommunity, draft.id),
      DomainError,
    );

    const approved = service.approveBatch(registrarCommunity, draft.id);
    assert.equal(approved.status, "APPROVED");

    const { batch: anchored, certificates } = service.anchorBatch(
      registrarCommunity,
      draft.id,
      {
        merkleRoot: "root:comm-1",
        cardanoTxHash: "tx:comm-1",
      },
    );
    assert.equal(anchored.status, "ANCHORED");
    assert.equal(certificates.length, 1);
    assert.equal(certificates[0].status, "ACTIVE");
  });

  it("enforces Clerk vs Registrar RBAC and blocks Clerk self-approval", () => {
    const batch = service.createDraftBatch(clerkState, {
      institutionId: stateInstitution.id,
      items: [
        {
          subjectUuid: "subj-201",
          credentialType: "NATIONAL_EXAM_RESULT",
          payloadHash: "sha256:hash201",
          idCommitment: "commit:201",
        },
      ],
    });
    assert.equal(batch.status, "DRAFT");

    assert.throws(
      () => service.approveBatch(clerkState, batch.id),
      DomainError,
    );

    const approved: IssuanceBatch = service.approveBatch(
      registrarState,
      batch.id,
    );
    assert.equal(approved.status, "APPROVED");
    assert.equal(approved.approvedBy, registrarState.id);
  });

  it("blocks Registrar from approving a batch they created themselves (strict Maker-Checker)", () => {
    const batch = service.createDraftBatch(registrarState, {
      institutionId: stateInstitution.id,
      items: [
        {
          subjectUuid: "subj-202",
          credentialType: "OFFICIAL_CHARTER",
          payloadHash: "sha256:hash202",
          idCommitment: "commit:202",
        },
      ],
    });

    assert.throws(
      () => service.approveBatch(registrarState, batch.id),
      DomainError,
    );
    assert.equal(
      service
        .getAuditLogs()
        .some((a: AuditLogEntry) => a.action === "SELF_APPROVAL_BLOCKED"),
      true,
    );
  });

  it("enforces DRAFT -> APPROVED -> ANCHORED batch transitions and issues certificates only on ANCHOR", () => {
    const batch = service.createDraftBatch(clerkState, {
      institutionId: stateInstitution.id,
      items: [
        {
          subjectUuid: "subj-301",
          credentialType: "NATIONAL_EXAM_RESULT",
          payloadHash: "sha256:hash301",
          idCommitment: "commit:301",
        },
      ],
    });

    assert.throws(
      () =>
        service.anchorBatch(registrarState, batch.id, {
          merkleRoot: "root:301",
          cardanoTxHash: "cardano_tx_301",
          midnightTxHash: "midnight_tx_301",
        }),
      DomainError,
    );

    service.approveBatch(registrarState, batch.id);

    const { batch: anchored, certificates } = service.anchorBatch(
      registrarState,
      batch.id,
      {
        merkleRoot: "root:301",
        cardanoTxHash: "cardano_tx_301",
        midnightTxHash: "midnight_tx_301",
      },
    );

    assert.equal(anchored.status, "ANCHORED");
    assert.equal(anchored.cardanoTxHash, "cardano_tx_301");
    assert.equal(certificates.length, 1);
    assert.equal(certificates[0].status, "ACTIVE");
  });

  it("rejects in-place mutation of issued certificates and logs the attempt", () => {
    const batch = service.createDraftBatch(clerkState, {
      institutionId: stateInstitution.id,
      items: [
        {
          subjectUuid: "subj-401",
          credentialType: "NATIONAL_EXAM_RESULT",
          payloadHash: "sha256:orig",
          idCommitment: "commit:401",
        },
      ],
    });
    service.approveBatch(registrarState, batch.id);
    const { certificates } = service.anchorBatch(registrarState, batch.id, {
      merkleRoot: "root:401",
      cardanoTxHash: "tx:401",
    });

    const cert: Certificate = certificates[0];
    assert.throws(
      () =>
        service.mutateCertificateInPlace(registrarState, cert.id, {
          payloadHash: "sha256:tampered",
        }),
      DomainError,
    );

    const stored = service.getCertificate(cert.id);
    assert.equal(stored.payloadHash, "sha256:orig");
    assert.equal(
      service
        .getAuditLogs()
        .some(
          (a: AuditLogEntry) =>
            a.action === "CERT_MUTATION_BLOCKED" && a.targetId === cert.id,
        ),
      true,
    );
  });

  it("revokes an ACTIVE certificate and re-issues a new certificate linked via superseded_by_cert_id", () => {
    const batch = service.createDraftBatch(clerkState, {
      institutionId: stateInstitution.id,
      items: [
        {
          subjectUuid: "subj-501",
          credentialType: "OFFICIAL_CHARTER",
          payloadHash: "sha256:v1",
          idCommitment: "commit:501",
        },
      ],
    });
    service.approveBatch(registrarState, batch.id);
    const { certificates } = service.anchorBatch(registrarState, batch.id, {
      merkleRoot: "root:501",
      cardanoTxHash: "tx:501",
    });

    const original = certificates[0];
    const { revokedCert, replacementCert } =
      service.revokeAndReissueCertificate(registrarState, original.id, {
        revocationReason: "Clerical name correction required",
        replacementPayloadHash: "sha256:v2",
        replacementIdCommitment: "commit:501-v2",
        cardanoTxHash: "tx:501-reissue",
      });

    assert.equal(revokedCert.status, "REVOKED");
    assert.equal(
      revokedCert.revocationReason,
      "Clerical name correction required",
    );
    assert.equal(revokedCert.supersededByCertId, replacementCert.id);

    assert.notEqual(replacementCert.id, original.id);
    assert.equal(replacementCert.status, "ACTIVE");
    assert.equal(replacementCert.payloadHash, "sha256:v2");

    assert.throws(
      () =>
        service.revokeCertificate(
          registrarState,
          revokedCert.id,
          "Duplicate revocation",
        ),
      DomainError,
    );
  });

  it("enforces append-only audit_logs (rejects updates and deletes)", () => {
    service.createDraftBatch(clerkState, {
      institutionId: stateInstitution.id,
      items: [
        {
          subjectUuid: "subj-601",
          credentialType: "NATIONAL_EXAM_RESULT",
          payloadHash: "sha256:601",
          idCommitment: "commit:601",
        },
      ],
    });

    const firstLog = service.getAuditLogs()[0];
    assert.throws(() => service.tamperAuditLog(firstLog.id), DomainError);
  });
});
