import test from "node:test";
import assert from "node:assert/strict";
import {
  normalizeAndValidateIdentifier,
  computeIdCommitment,
  IdentityValidationError,
} from "../src/identity-commitment.js";

test("validates and normalizes old 9-digit Sri Lankan NICs (male & female, V & X)", () => {
  const maleV = normalizeAndValidateIdentifier(" 950451234v ");
  assert.deepEqual(maleV, {
    idType: "NIC_OLD",
    normalizedValue: "950451234V",
    birthYear: 1995,
    gender: "M",
    dayOfYear: 45,
  });

  const femaleX = normalizeAndValidateIdentifier("926215678x");
  assert.deepEqual(femaleX, {
    idType: "NIC_OLD",
    normalizedValue: "926215678X",
    birthYear: 1992,
    gender: "F",
    dayOfYear: 121,
  });

  const leapMale = normalizeAndValidateIdentifier("963660001V");
  assert.equal(leapMale.idType, "NIC_OLD");
  if (leapMale.idType === "NIC_OLD") {
    assert.equal(leapMale.birthYear, 1996);
    assert.equal(leapMale.dayOfYear, 366);
  }
});

test("rejects invalid old 9-digit Sri Lankan NICs without leaking raw input in error message", () => {
  const secretInput = "889991234V";
  assert.throws(
    () => normalizeAndValidateIdentifier(secretInput),
    (err: unknown) => {
      assert.ok(err instanceof IdentityValidationError);
      assert.equal(err.code, "INVALID_NIC_OLD");
      assert.equal(err.message.includes(secretInput), false);
      return true;
    },
  );

  assert.throws(
    () => normalizeAndValidateIdentifier("953661234V"),
    IdentityValidationError,
  );

  assert.throws(
    () => normalizeAndValidateIdentifier("958661234V"),
    IdentityValidationError,
  );

  assert.throws(
    () => normalizeAndValidateIdentifier("950001234V"),
    IdentityValidationError,
  );
  assert.throws(
    () => normalizeAndValidateIdentifier("955001234V"),
    IdentityValidationError,
  );
});

test("validates and normalizes new 12-digit Sri Lankan NICs", () => {
  const nic12Male = normalizeAndValidateIdentifier("199801204567");
  assert.deepEqual(nic12Male, {
    idType: "NIC_NEW",
    normalizedValue: "199801204567",
    birthYear: 1998,
    gender: "M",
    dayOfYear: 12,
  });

  const nic12Female = normalizeAndValidateIdentifier(" 200175001234 ");
  assert.deepEqual(nic12Female, {
    idType: "NIC_NEW",
    normalizedValue: "200175001234",
    birthYear: 2001,
    gender: "F",
    dayOfYear: 250,
  });
});

test("rejects invalid 12-digit Sri Lankan NICs", () => {
  assert.throws(
    () => normalizeAndValidateIdentifier("180001204567"),
    IdentityValidationError,
  );
  assert.throws(
    () => normalizeAndValidateIdentifier("203501204567"),
    IdentityValidationError,
  );
  assert.throws(
    () => normalizeAndValidateIdentifier("199840004567"),
    IdentityValidationError,
  );
});

test("validates and normalizes Sri Lankan Passport numbers and rejects invalid ones", () => {
  const passport = normalizeAndValidateIdentifier(" n1234567 ");
  assert.deepEqual(passport, {
    idType: "PASSPORT",
    normalizedValue: "N1234567",
  });

  const secretPassport = "INVALID_PASSPORT_999";
  assert.throws(
    () => normalizeAndValidateIdentifier(secretPassport),
    (err: unknown) => {
      assert.ok(err instanceof IdentityValidationError);
      assert.equal(err.message.includes(secretPassport), false);
      return true;
    },
  );
});

test("computes deterministic, domain-separated id_commitment without exposing inputs", () => {
  const saltA =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const saltB =
    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

  const c1 = computeIdCommitment("950451234V", saltA);
  const c2 = computeIdCommitment("950451234V", saltA);
  const cDifferentSalt = computeIdCommitment("950451234V", saltB);
  const cDifferentId = computeIdCommitment("950451235V", saltA);

  assert.match(c1, /^[0-9a-f]{64}$/);
  assert.equal(c1, c2);
  assert.notEqual(c1, cDifferentSalt);
  assert.notEqual(c1, cDifferentId);

  assert.throws(
    () => computeIdCommitment("950451234V", ""),
    (err: unknown) => {
      assert.ok(err instanceof IdentityValidationError);
      assert.equal(err.message.includes(saltA), false);
      return true;
    },
  );
});
