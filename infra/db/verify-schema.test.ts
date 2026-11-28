import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, it } from "node:test";

const SCHEMA_PATH = resolve("infra/db/schema.sql");

describe("PostgreSQL baseline schema & invariants", () => {
  it("defines all required tables, check constraints, and immutability triggers in schema.sql", () => {
    const sql = readFileSync(SCHEMA_PATH, "utf8");

    for (const table of [
      "subjects",
      "institutions",
      "institution_keys",
      "issuance_batches",
      "certificates",
      "audit_logs",
    ]) {
      assert.match(
        sql,
        new RegExp(`CREATE TABLE IF NOT EXISTS ${table}\\b`, "i"),
      );
    }

    assert.match(sql, /STATE.*ACCREDITED.*COMMUNITY/s);
    assert.match(sql, /DRAFT.*APPROVED.*ANCHORED/s);
    assert.match(sql, /ACTIVE.*REVOKED.*EXPIRED/s);
    assert.match(sql, /valid_to IS NULL OR valid_to > valid_from/i);
    assert.match(sql, /audit_logs_append_only/i);
    assert.match(sql, /BEFORE UPDATE OR DELETE ON audit_logs/i);
    assert.match(sql, /certificates_immutability_guard/i);
    assert.match(sql, /BEFORE UPDATE ON certificates/i);
  });

  it(
    "enforces append-only audit_logs, key window bounds, and certificate immutability against PostgreSQL when DATABASE_URL is set",
    { skip: !process.env.DATABASE_URL ? "DATABASE_URL not set" : false },
    async () => {
      // Dynamic import so offline runs without pg installed still pass structural checks
      const pgModule = await import("pg");
      const client = new pgModule.Client({
        connectionString: process.env.DATABASE_URL,
      });
      await client.connect();

      try {
        const schemaSql = readFileSync(SCHEMA_PATH, "utf8");
        await client.query(schemaSql);

        // Reject invalid key window (valid_to <= valid_from)
        await assert.rejects(async () => {
          await client.query(
            `INSERT INTO institutions (id, name, registration_no, trust_tier, status)
             VALUES ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'Test Uni', 'REG-001', 'STATE', 'ACTIVE')`,
          );
          await client.query(
            `INSERT INTO institution_keys (id, institution_id, public_key, kms_key_ref, valid_from, valid_to)
             VALUES (
               'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
               'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
               'ed25519:pubkey',
               'vault://keys/test-1',
               '2026-06-01T00:00:00Z',
               '2026-05-01T00:00:00Z'
             )`,
          );
        });

        // Reject UPDATE and DELETE on audit_logs
        await client.query(
          `INSERT INTO audit_logs (id, actor_id, actor_role, action, target_type, target_id, metadata_json)
           VALUES (
             'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
             'system',
             'SYSTEM',
             'VERIFY_CERT',
             'certificate',
             'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
             '{"status":"VALID"}'::jsonb
           )`,
        );

        await assert.rejects(async () => {
          await client.query(
            `UPDATE audit_logs SET action = 'TAMPERED' WHERE id = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'`,
          );
        }, /append-only/i);

        await assert.rejects(async () => {
          await client.query(
            `DELETE FROM audit_logs WHERE id = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'`,
          );
        }, /append-only/i);

        // Reject mutating payload_hash on certificates
        await client.query(
          `INSERT INTO subjects (id, status) VALUES ('eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee', 'ACTIVE')`,
        );
        await client.query(
          `INSERT INTO issuance_batches (id, institution_id, merkle_root, status, created_by)
           VALUES (
             'ffffffff-ffff-4fff-8fff-ffffffffffff',
             'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
             '${"11".repeat(32)}',
             'DRAFT',
             'clerk-1'
           )`,
        );
        await client.query(
          `INSERT INTO certificates (
             id, batch_id, subject_id, institution_id, credential_type,
             payload_hash, id_commitment, status
           )
           VALUES (
             '12121212-1212-4212-8212-121212121212',
             'ffffffff-ffff-4fff-8fff-ffffffffffff',
             'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
             'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
             'DEGREE',
             '${"22".repeat(32)}',
             '${"33".repeat(32)}',
             'ACTIVE'
           )`,
        );

        await assert.rejects(async () => {
          await client.query(
            `UPDATE certificates SET payload_hash = '${"99".repeat(32)}' WHERE id = '12121212-1212-4212-8212-121212121212'`,
          );
        }, /immutable/i);
      } finally {
        await client.end();
      }
    },
  );
});
