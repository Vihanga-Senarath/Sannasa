import { createHash } from "node:crypto";

export type IdentifierType = "NIC_OLD" | "NIC_NEW" | "PASSPORT";

export type NormalizedIdentifier =
  | {
      idType: "NIC_OLD" | "NIC_NEW";
      normalizedValue: string;
      birthYear: number;
      gender: "M" | "F";
      dayOfYear: number;
    }
  | {
      idType: "PASSPORT";
      normalizedValue: string;
    };

export type ValidationErrorCode =
  | "INVALID_NIC_OLD"
  | "INVALID_NIC_NEW"
  | "INVALID_PASSPORT"
  | "INVALID_IDENTIFIER"
  | "INVALID_SALT";

export class IdentityValidationError extends Error {
  public readonly code: ValidationErrorCode;

  constructor(code: ValidationErrorCode, safeMessage: string) {
    super(safeMessage);
    this.name = "IdentityValidationError";
    this.code = code;
  }
}

const DOMAIN_SEP_ID_COMMITMENT = "sannasa:id_commitment:v1\0";
const NIC_OLD_REGEX = /^([0-9]{2})([0-9]{3})([0-9]{4})([VX])$/;
const NIC_NEW_REGEX = /^([0-9]{4})([0-9]{3})([0-9]{5})$/;
const PASSPORT_LK_REGEX = /^([A-Z])([0-9]{7})$/;

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function decodeGenderAndDay(
  rawDayCode: number,
  birthYear: number,
): { gender: "M" | "F"; dayOfYear: number } | null {
  const maxDay = isLeapYear(birthYear) ? 366 : 365;

  if (rawDayCode >= 1 && rawDayCode <= maxDay) {
    return { gender: "M", dayOfYear: rawDayCode };
  }

  const femaleDay = rawDayCode - 500;
  if (femaleDay >= 1 && femaleDay <= maxDay) {
    return { gender: "F", dayOfYear: femaleDay };
  }

  return null;
}

function resolveOldNicBirthYear(yy: number, currentYear: number): number {
  const currentCenturyBase = Math.floor(currentYear / 100) * 100;
  const candidate = currentCenturyBase + yy;
  return candidate > currentYear ? candidate - 100 : candidate;
}

export function normalizeAndValidateIdentifier(
  rawInput: string,
  options?: { currentYear?: number },
): NormalizedIdentifier {
  const currentYear = options?.currentYear ?? new Date().getUTCFullYear();
  const compact = rawInput.trim().toUpperCase().replace(/[\s-]/g, "");

  if (!compact) {
    throw new IdentityValidationError(
      "INVALID_IDENTIFIER",
      "Identifier must be a non-empty string",
    );
  }

  const oldMatch = NIC_OLD_REGEX.exec(compact);
  if (oldMatch) {
    const yy = Number(oldMatch[1]);
    const dayCode = Number(oldMatch[2]);
    const birthYear = resolveOldNicBirthYear(yy, currentYear);
    const decoded = decodeGenderAndDay(dayCode, birthYear);

    if (!decoded) {
      throw new IdentityValidationError(
        "INVALID_NIC_OLD",
        "Invalid old NIC birth-day or gender encoding",
      );
    }

    return {
      idType: "NIC_OLD",
      normalizedValue: compact,
      birthYear,
      gender: decoded.gender,
      dayOfYear: decoded.dayOfYear,
    };
  }

  const newMatch = NIC_NEW_REGEX.exec(compact);
  if (newMatch) {
    const birthYear = Number(newMatch[1]);
    const dayCode = Number(newMatch[2]);

    if (birthYear < 1900 || birthYear > currentYear) {
      throw new IdentityValidationError(
        "INVALID_NIC_NEW",
        "New NIC birth year is outside valid range",
      );
    }

    const decoded = decodeGenderAndDay(dayCode, birthYear);
    if (!decoded) {
      throw new IdentityValidationError(
        "INVALID_NIC_NEW",
        "Invalid new NIC birth-day or gender encoding",
      );
    }

    return {
      idType: "NIC_NEW",
      normalizedValue: compact,
      birthYear,
      gender: decoded.gender,
      dayOfYear: decoded.dayOfYear,
    };
  }

  if (PASSPORT_LK_REGEX.test(compact)) {
    return {
      idType: "PASSPORT",
      normalizedValue: compact,
    };
  }

  throw new IdentityValidationError(
    "INVALID_IDENTIFIER",
    "Unsupported or malformed Sri Lankan NIC or Passport format",
  );
}

export function computeIdCommitment(
  normalizedId: string,
  subjectSecretSalt: string,
): string {
  const trimmedId = normalizedId.trim();
  const trimmedSalt = subjectSecretSalt.trim();

  if (!trimmedId) {
    throw new IdentityValidationError(
      "INVALID_IDENTIFIER",
      "Normalized identifier cannot be empty",
    );
  }
  if (!trimmedSalt || trimmedSalt.length < 16) {
    throw new IdentityValidationError(
      "INVALID_SALT",
      "Subject secret salt is missing or below minimum length",
    );
  }

  return createHash("sha256")
    .update(DOMAIN_SEP_ID_COMMITMENT, "utf8")
    .update(trimmedId, "utf8")
    .update("\0", "utf8")
    .update(trimmedSalt, "utf8")
    .digest("hex");
}
