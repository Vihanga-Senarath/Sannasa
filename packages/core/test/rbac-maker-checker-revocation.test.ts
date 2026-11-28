import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";
import {
  DomainError,
  type Actor,
  type AuditLogEntry,
  type Certificate,
  type Institution,
  type IssuanceBatch,
  IssuanceGovernanceService,
} from "../src/governance-service.js";

describe("RBAC, Maker-Checker, Tier Boundaries & Revocation/Re-issuance", () => {
  let service: IssuanceGovernanceService;
  let stateInstitution: Institution;
  let communityInstitution: Institution;

  const clerkState: Actor = {
    id: "clerk-1",
    role: "CLERK",
    institutionId: "inst-state-1",
  };
  const registrarState: Actor = {
    id: "reg-1",
    role: "REGISTRAR",
    institutionId: "inst-state-1",
  };
  const registrarStateTwo: Actor = {
    id: "reg-2",
    role: "REGISTRAR",
    institutionId: "inst-state-1",
  };
  const clerkCommunity: Actor = {
    id: "clerk-comm-1",
    role: "CLERK",
    institutionId: "inst-comm-1",
  };
  const registrarCommunity: Actor = {
    id: "reg-comm-1",
    role: "REGISTRAR",
    institutionId: "inst-comm-1",
  };

  beforeEach(() => {
    service = new IssuanceGovernanceService();

    stateInstitution = service.registerInstitution({
      id: "inst-state-1",
      name: "Department of Examinations",
      trustTier: "STATE",
      allowedCredentialTypes: ["NATIONAL_EXAM_RESULT", "DEGREE_ATTESTATION"],
    });

    communityInstitution = service.registerInstitution({
      id: "inst-comm-1",
      name: "Colombo Civic Guild",
      trustTier: "COMMUNITY",
      allowedCredentialTypes: ["WORKSHOP_BADGE"],
    });
  });

  it("enforces trust tier boundaries on institution registration and batch creation", () => {
    assert.throws(
      () =>
        service.registerInstitution({
          id: "inst-bad-comm",
          name: "Unauthorized Guild",
          trustTier: "COMMUNITY",
          allowedCredentialTypes: ["NATIONAL_EXAM_RESULT"],
        }),
      DomainError,
    );

    assert.throws(
      () =>
        service.createDraftBatch(clerkCommunity, {
          institutionId: communityInstitution.id,
          items: [
            {
              subjectUuid: "subj-1",
              credentialType: "NATIONAL_EXAM_RESULT",
              payloadHash: "hash-1",
              idCommitment: "comm-1",
            },
          ],
        }),
      DomainError,
    );
  });

  it("supports DRAFT -> APPROVED -> ANCHORED workflow across CLERK and REGISTRAR", () => {
    const draft: IssuanceBatch = service.createDraftBatch(clerkState, {
      institutionId: stateInstitution.id,
      items: [
        {
          subjectUuid: "subj-101",
          credentialType: "NATIONAL_EXAM_RESULT",
          payloadHash: "sha256:payload-101",
          idCommitment: "commit:101",
        },
      ],
    });
    assert.equal(draft.status, "DRAFT");

    assert.throws(
      () => service.approveBatch(clerkState, draft.id),
      DomainError,
    );

    const approved = service.approveBatch(registrarState, draft.id);
    assert.equal(approved.status, "APPROVED");
    assert.equal(approved.approvedBy, registrarState.id);

    const { batch: anchored, certificates } = service.anchorBatch(
      registrarState,
      draft.id,
      {
        merkleRoot: "root:state-1",
        cardanoTxHash: "tx:state-1",
      },
    );
    assert.equal(anchored.status, "ANCHORED");
    assert.equal(certificates.length, 1);
    assert.equal(certificates[0].status, "ACTIVE");
  });

  it("supports COMMUNITY tier DRAFT -> APPROVED -> ANCHORED workflow", () => {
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
  });

  it("blocks self-approval (maker-checker violation)", () => {
    const batch = service.createDraftBatch(clerkState, {
      institutionId: stateInstitution.id,
      items: [
        {
          subjectUuid: "subj-201",
          credentialType: "NATIONAL_EXAM_RESULT",
          payloadHash: "sha256:payload-201",
          idCommitment: "commit:201",
        },
      ],
    });

    const selfDraft = service.createDraftBatch(registrarState, {
      institutionId: stateInstitution.id,
      items: [
        {
          subjectUuid: "subj-202",
          credentialType: "NATIONAL_EXAM_RESULT",
          payloadHash: "sha256:payload-202",
          idCommitment: "commit:202",
        },
      ],
    });

    assert.throws(
      () => service.approveBatch(registrarState, selfDraft.id),
      DomainError,
    );
    assert.equal(
      service.approveBatch(registrarStateTwo, batch.id).status,
      "APPROVED",
    );
  });

  it("blocks anchoring an unapproved DRAFT batch", () => {
    const batch = service.createDraftBatch(clerkState, {
      institutionId: stateInstitution.id,
      items: [
        {
          subjectUuid: "subj-301",
          credentialType: "NATIONAL_EXAM_RESULT",
          payloadHash: "sha256:payload-301",
          idCommitment: "commit:301",
        },
      ],
    });

    assert.throws(
      () =>
        service.anchorBatch(registrarState, batch.id, {
          merkleRoot: "root:301",
          cardanoTxHash: "tx:301",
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
        cardanoTxHash: "tx:301",
        midnightTxHash: "midnight_tx_301",
      },
    );
    assert.equal(anchored.status, "ANCHORED");
    assert.equal(certificates.length, 1);
  });

  it("prohibits in-place certificate mutation", () => {
    const batch = service.createDraftBatch(clerkState, {
      institutionId: stateInstitution.id,
      items: [
        {
          subjectUuid: "subj-401",
          credentialType: "NATIONAL_EXAM_RESULT",
          payloadHash: "sha256:payload-401",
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
    assert.equal(stored.payloadHash, "sha256:payload-401");
  });

  it("revokes and re-issues certificates while preserving history and audit log immutability", () => {
    const batch = service.createDraftBatch(clerkState, {
      institutionId: stateInstitution.id,
      items: [
        {
          subjectUuid: "subj-501",
          credentialType: "NATIONAL_EXAM_RESULT",
          payloadHash: "sha256:payload-501",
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

    assert.throws(
      () =>
        service.revokeAndReissueCertificate(registrarState, original.id, {
          revocationReason: "   ",
          replacementPayloadHash: "sha256:payload-502",
          replacementIdCommitment: "commit:502",
          cardanoTxHash: "tx:502",
        }),
      DomainError,
    );

    const { revokedCert, replacementCert } =
      service.revokeAndReissueCertificate(registrarState, original.id, {
        revocationReason: "Clerical grade correction",
        replacementPayloadHash: "sha256:payload-502",
        replacementIdCommitment: "commit:502",
        cardanoTxHash: "tx:502",
      });

    assert.equal(revokedCert.status, "REVOKED");
    assert.equal(revokedCert.payloadHash, "sha256:payload-501");
    assert.equal(revokedCert.supersededByCertId, replacementCert.id);
    assert.equal(replacementCert.status, "ACTIVE");
    assert.equal(replacementCert.payloadHash, "sha256:payload-502");

    const logs: readonly AuditLogEntry[] = service.getAuditLogs();
    assert.ok(logs.length > 0);
    assert.throws(() => service.tamperAuditLog(logs[0].id), DomainError);
  });
});
