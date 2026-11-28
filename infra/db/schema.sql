-- Sannasa Baseline Schema (Development)
-- Enforces non-PII relational anchors, key validity bounds, certificate immutability,
-- and append-only audit logging.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Minimal non-PII subject anchor (never keyed by NIC or Passport)
CREATE TABLE IF NOT EXISTS subjects (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Issuing institutions (Tier 1: STATE / ACCREDITED, Tier 2: COMMUNITY)
CREATE TABLE IF NOT EXISTS institutions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  registration_no TEXT NOT NULL UNIQUE,
  trust_tier TEXT NOT NULL CHECK (trust_tier IN ('STATE', 'ACCREDITED', 'COMMUNITY')),
  cardano_did TEXT,
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'ACTIVE', 'SUSPENDED', 'REVOKED')),
  approved_by TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Institutional signing keys with explicit validity windows and rotation/revocation timestamps
CREATE TABLE IF NOT EXISTS institution_keys (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  institution_id UUID NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
  public_key TEXT NOT NULL,
  kms_key_ref TEXT NOT NULL,
  valid_from TIMESTAMPTZ NOT NULL,
  valid_to TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT institution_keys_valid_window CHECK (valid_to IS NULL OR valid_to > valid_from)
);

-- Batch issuance containers anchoring a deterministic Merkle root
CREATE TABLE IF NOT EXISTS issuance_batches (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  institution_id UUID NOT NULL REFERENCES institutions(id),
  merkle_root TEXT NOT NULL,
  cardano_tx_hash TEXT,
  midnight_tx_hash TEXT,
  status TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'APPROVED', 'ANCHORED')),
  created_by TEXT NOT NULL,
  approved_by TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  anchored_at TIMESTAMPTZ
);

-- Issued verifiable credentials (immutable cryptographic bindings; revoke + re-issue for corrections)
CREATE TABLE IF NOT EXISTS certificates (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  batch_id UUID REFERENCES issuance_batches(id),
  subject_id UUID NOT NULL REFERENCES subjects(id),
  institution_id UUID NOT NULL REFERENCES institutions(id),
  signing_key_id UUID REFERENCES institution_keys(id),
  credential_type TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  id_commitment TEXT NOT NULL,
  merkle_proof_json JSONB,
  artifact_uri TEXT,
  signature TEXT,
  issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ,
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED')),
  revocation_reason TEXT,
  superseded_by_cert_id UUID REFERENCES certificates(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT certificates_revocation_reason_check CHECK (
    status <> 'REVOKED' OR (revocation_reason IS NOT NULL AND length(trim(revocation_reason)) > 0)
  )
);

-- Append-only audit trail for governance, issuance, revocation, and verification events
CREATE TABLE IF NOT EXISTS audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  actor_id TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_institution_keys_institution_id ON institution_keys(institution_id);
CREATE INDEX IF NOT EXISTS idx_issuance_batches_institution_id ON issuance_batches(institution_id);
CREATE INDEX IF NOT EXISTS idx_certificates_subject_id ON certificates(subject_id);
CREATE INDEX IF NOT EXISTS idx_certificates_institution_id ON certificates(institution_id);
CREATE INDEX IF NOT EXISTS idx_certificates_payload_hash ON certificates(payload_hash);
CREATE INDEX IF NOT EXISTS idx_audit_logs_target ON audit_logs(target_type, target_id);

-- Trigger: audit_logs is strictly append-only
CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only; UPDATE and DELETE are forbidden';
END;
$$;

DROP TRIGGER IF EXISTS audit_logs_append_only ON audit_logs;
CREATE TRIGGER audit_logs_append_only
BEFORE UPDATE OR DELETE ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION prevent_audit_log_mutation();

-- Trigger: prevent mutating immutable credential fields after creation
CREATE OR REPLACE FUNCTION guard_certificate_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.batch_id IS DISTINCT FROM OLD.batch_id
     OR NEW.subject_id IS DISTINCT FROM OLD.subject_id
     OR NEW.institution_id IS DISTINCT FROM OLD.institution_id
     OR NEW.signing_key_id IS DISTINCT FROM OLD.signing_key_id
     OR NEW.credential_type IS DISTINCT FROM OLD.credential_type
     OR NEW.payload_hash IS DISTINCT FROM OLD.payload_hash
     OR NEW.id_commitment IS DISTINCT FROM OLD.id_commitment
     OR NEW.merkle_proof_json IS DISTINCT FROM OLD.merkle_proof_json
     OR NEW.issued_at IS DISTINCT FROM OLD.issued_at THEN
    RAISE EXCEPTION 'certificates are immutable; use revocation and re-issuance instead';
  END IF;

  IF OLD.status = 'REVOKED' AND NEW.status <> 'REVOKED' THEN
    RAISE EXCEPTION 'revoked certificates cannot be un-revoked';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS certificates_immutability_guard ON certificates;
CREATE TRIGGER certificates_immutability_guard
BEFORE UPDATE ON certificates
FOR EACH ROW
EXECUTE FUNCTION guard_certificate_immutability();