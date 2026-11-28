import test from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import {
  IdentityVaultService,
  type IdentityVaultStore,
  type KmsEnvelopeProvider,
  type SafeLogger,
  type SubjectIdentifierRow,
  type SubjectRecord,
} from "../src/identity-vault.js";

function createInMemoryKms(): KmsEnvelopeProvider {
  const kek = randomBytes(32);
  return {
    async wrapKey(plaintextDek: Buffer) {
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", kek, iv);
      const ct = Buffer.concat([cipher.update(plaintextDek), cipher.final()]);
      return {
        keyId: "vault-kek-v1",
        wrappedDekBase64: Buffer.concat([iv, cipher.getAuthTag(), ct]).toString(
          "base64",
        ),
      };
    },
    async unwrapKey(_keyId: string, wrappedDekBase64: string) {
      const buf = Buffer.from(wrappedDekBase64, "base64");
      const iv = buf.subarray(0, 12);
      const tag = buf.subarray(12, 28);
      const ct = buf.subarray(28);
      const decipher = createDecipheriv("aes-256-gcm", kek, iv);
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(ct), decipher.final()]);
    },
  };
}

function createInMemoryStore(): IdentityVaultStore {
  const subjects = new Map<string, SubjectRecord>();
  const identifiers: SubjectIdentifierRow[] = [];
  const blindIndexToSubject = new Map<string, string>();

  return {
    async getSubjectById(subjectId) {
      return subjects.get(subjectId) ?? null;
    },
    async findSubjectIdByBlindIndex(blindIndexHash) {
      return blindIndexToSubject.get(blindIndexHash) ?? null;
    },
    async insertSubject(record) {
      subjects.set(record.id, record);
    },
    async insertIdentifier(row) {
      identifiers.push(row);
      blindIndexToSubject.set(row.blindIndexHash, row.subjectId);
    },
    async listIdentifiersBySubject(subjectId) {
      return identifiers.filter((r) => r.subjectId === subjectId);
    },
  };
}

test("preserves subject_uuid and derives deterministic commitments across old NIC, new NIC, and Passport without leaking plaintext", async () => {
  const logEntries: string[] = [];
  const logger: SafeLogger = {
    info: (msg, meta) => logEntries.push(JSON.stringify({ msg, meta })),
    warn: (msg, meta) => logEntries.push(JSON.stringify({ msg, meta })),
    error: (msg, meta) => logEntries.push(JSON.stringify({ msg, meta })),
  };

  const store = createInMemoryStore();
  const kms = createInMemoryKms();
  const service = new IdentityVaultService(
    store,
    kms,
    "test-blind-index-pepper-v1",
    logger,
  );

  const oldNic = "950451234V";
  const newNic = "199504501234";
  const passport = "N9876543";

  const onboarded = await service.onboardSubject({ rawIdentifier: oldNic });
  const linkedNewNic = await service.linkIdentifierToSubject({
    subjectUuid: onboarded.subjectUuid,
    rawIdentifier: newNic,
  });
  const linkedPassport = await service.linkIdentifierToSubject({
    subjectUuid: onboarded.subjectUuid,
    rawIdentifier: passport,
  });

  assert.equal(linkedNewNic.subjectUuid, onboarded.subjectUuid);
  assert.equal(linkedPassport.subjectUuid, onboarded.subjectUuid);

  assert.match(onboarded.idCommitment, /^[0-9a-f]{64}$/);
  assert.match(linkedNewNic.idCommitment, /^[0-9a-f]{64}$/);
  assert.match(linkedPassport.idCommitment, /^[0-9a-f]{64}$/);
  assert.notEqual(onboarded.idCommitment, linkedNewNic.idCommitment);

  const storedRows = await store.listIdentifiersBySubject(
    onboarded.subjectUuid,
  );
  assert.equal(storedRows.length, 3);
  const serializedStore = JSON.stringify(storedRows);
  const serializedLogs = logEntries.join("\n");

  for (const rawPii of [oldNic, newNic, passport]) {
    assert.equal(serializedStore.includes(rawPii), false);
    assert.equal(serializedLogs.includes(rawPii), false);
  }
});
