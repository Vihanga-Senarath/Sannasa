import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  randomBytes,
  randomUUID,
} from "node:crypto";
import {
  computeIdCommitment,
  normalizeAndValidateIdentifier,
  type IdentifierType,
} from "./identity-commitment.js";

export interface KmsEnvelopeProvider {
  wrapKey(
    plaintextDek: Buffer,
  ): Promise<{ keyId: string; wrappedDekBase64: string }>;
  unwrapKey(keyId: string, wrappedDekBase64: string): Promise<Buffer>;
}

export interface SafeLogger {
  info(msg: string, meta?: Record<string, unknown>): void;
  warn(msg: string, meta?: Record<string, unknown>): void;
  error(msg: string, meta?: Record<string, unknown>): void;
}

export interface SubjectRecord {
  id: string;
  status: "ACTIVE" | "SUSPENDED";
  commitmentSaltEnc: string;
  createdAt: string;
}

export interface SubjectIdentifierRow {
  id: string;
  subjectId: string;
  idType: IdentifierType;
  encryptedValue: string;
  blindIndexHash: string;
  commitmentSaltEnc: string;
  kycStatus: "PENDING" | "VERIFIED" | "REJECTED";
  verifiedAt: string | null;
}

export interface IdentityVaultStore {
  getSubjectById(subjectId: string): Promise<SubjectRecord | null>;
  findSubjectIdByBlindIndex(blindIndexHash: string): Promise<string | null>;
  insertSubject(record: SubjectRecord): Promise<void>;
  insertIdentifier(row: SubjectIdentifierRow): Promise<void>;
  listIdentifiersBySubject(subjectId: string): Promise<SubjectIdentifierRow[]>;
}

export async function envelopeEncrypt(
  plaintext: string,
  kms: KmsEnvelopeProvider,
): Promise<string> {
  const dek = randomBytes(32);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", dek, iv);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(plaintext, "utf8")),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();
  const wrapped = await kms.wrapKey(dek);

  dek.fill(0);

  return JSON.stringify({
    v: 1,
    keyId: wrapped.keyId,
    wrappedDek: wrapped.wrappedDekBase64,
    iv: iv.toString("base64"),
    tag: authTag.toString("base64"),
    ct: ciphertext.toString("base64"),
  });
}

export async function envelopeDecrypt(
  envelopeJson: string,
  kms: KmsEnvelopeProvider,
): Promise<string> {
  const parsed = JSON.parse(envelopeJson) as {
    v: number;
    keyId: string;
    wrappedDek: string;
    iv: string;
    tag: string;
    ct: string;
  };
  const dek = await kms.unwrapKey(parsed.keyId, parsed.wrappedDek);
  try {
    const decipher = createDecipheriv(
      "aes-256-gcm",
      dek,
      Buffer.from(parsed.iv, "base64"),
    );
    decipher.setAuthTag(Buffer.from(parsed.tag, "base64"));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(parsed.ct, "base64")),
      decipher.final(),
    ]);
    return plain.toString("utf8");
  } finally {
    dek.fill(0);
  }
}

export function computeBlindIndex(
  normalizedValue: string,
  blindIndexPepper: string,
): string {
  return createHmac("sha256", blindIndexPepper)
    .update("sannasa:blind_index:v1\0", "utf8")
    .update(normalizedValue, "utf8")
    .digest("hex");
}

export class IdentityVaultService {
  constructor(
    private readonly store: IdentityVaultStore,
    private readonly kms: KmsEnvelopeProvider,
    private readonly blindIndexPepper: string,
    private readonly logger: SafeLogger,
  ) {}

  async onboardSubject(params: {
    rawIdentifier: string;
    kycStatus?: "PENDING" | "VERIFIED";
  }): Promise<{
    subjectUuid: string;
    idCommitment: string;
    identifierId: string;
  }> {
    const normalized = normalizeAndValidateIdentifier(params.rawIdentifier);
    const blindIndexHash = computeBlindIndex(
      normalized.normalizedValue,
      this.blindIndexPepper,
    );

    const existingSubjectId =
      await this.store.findSubjectIdByBlindIndex(blindIndexHash);
    if (existingSubjectId) {
      this.logger.warn("Duplicate identifier onboarding attempt rejected", {
        idType: normalized.idType,
      });
      throw new Error("Identifier is already linked to an existing subject");
    }

    const subjectUuid = randomUUID();
    const subjectSecretSalt = randomBytes(32).toString("hex");
    const commitmentSaltEnc = await envelopeEncrypt(
      subjectSecretSalt,
      this.kms,
    );
    const encryptedValue = await envelopeEncrypt(
      normalized.normalizedValue,
      this.kms,
    );

    const kycStatus = params.kycStatus ?? "VERIFIED";
    const subjectRecord: SubjectRecord = {
      id: subjectUuid,
      status: "ACTIVE",
      commitmentSaltEnc,
      createdAt: new Date().toISOString(),
    };

    const identifierRow: SubjectIdentifierRow = {
      id: randomUUID(),
      subjectId: subjectUuid,
      idType: normalized.idType,
      encryptedValue,
      blindIndexHash,
      commitmentSaltEnc,
      kycStatus,
      verifiedAt: kycStatus === "VERIFIED" ? new Date().toISOString() : null,
    };

    await this.store.insertSubject(subjectRecord);
    await this.store.insertIdentifier(identifierRow);

    const idCommitment = computeIdCommitment(
      normalized.normalizedValue,
      subjectSecretSalt,
    );

    this.logger.info("Provisioned subject and bound initial identifier", {
      subjectUuid,
      identifierId: identifierRow.id,
      idType: normalized.idType,
    });

    return { subjectUuid, idCommitment, identifierId: identifierRow.id };
  }

  async linkIdentifierToSubject(params: {
    subjectUuid: string;
    rawIdentifier: string;
    kycStatus?: "PENDING" | "VERIFIED";
  }): Promise<{
    subjectUuid: string;
    idCommitment: string;
    identifierId: string;
  }> {
    const subject = await this.store.getSubjectById(params.subjectUuid);
    if (!subject) {
      throw new Error("Subject not found");
    }

    const normalized = normalizeAndValidateIdentifier(params.rawIdentifier);
    const blindIndexHash = computeBlindIndex(
      normalized.normalizedValue,
      this.blindIndexPepper,
    );

    const existingOwner =
      await this.store.findSubjectIdByBlindIndex(blindIndexHash);
    if (existingOwner && existingOwner !== params.subjectUuid) {
      this.logger.warn("Identifier collision with another subject rejected", {
        subjectUuid: params.subjectUuid,
        idType: normalized.idType,
      });
      throw new Error("Identifier belongs to a different subject");
    }

    const subjectSecretSalt = await envelopeDecrypt(
      subject.commitmentSaltEnc,
      this.kms,
    );
    const encryptedValue = await envelopeEncrypt(
      normalized.normalizedValue,
      this.kms,
    );
    const kycStatus = params.kycStatus ?? "VERIFIED";

    const identifierRow: SubjectIdentifierRow = {
      id: randomUUID(),
      subjectId: params.subjectUuid,
      idType: normalized.idType,
      encryptedValue,
      blindIndexHash,
      commitmentSaltEnc: subject.commitmentSaltEnc,
      kycStatus,
      verifiedAt: kycStatus === "VERIFIED" ? new Date().toISOString() : null,
    };

    await this.store.insertIdentifier(identifierRow);

    const idCommitment = computeIdCommitment(
      normalized.normalizedValue,
      subjectSecretSalt,
    );

    this.logger.info("Linked additional identifier to existing subject", {
      subjectUuid: params.subjectUuid,
      identifierId: identifierRow.id,
      idType: normalized.idType,
    });

    return {
      subjectUuid: params.subjectUuid,
      idCommitment,
      identifierId: identifierRow.id,
    };
  }
}
