# Sannasa (සන්නස)

**Sannasa** is a verifiable credential and digital identity platform built on **Cardano** and **Midnight**. Inspired by historical Sri Lankan royal grants and official charters, Sannasa enables institutions to issue tamper-evident credentials anchored via deterministic Merkle roots on Cardano while preserving citizen privacy through zero-knowledge commitments and selective disclosure on Midnight.

---

## Core Architectural Invariants

- **No Raw PII On-Chain or in Public Responses**
  - Raw NIC numbers, Passport numbers, citizen names, dates of birth, and full credential payloads are never stored on Cardano, Midnight's public ledger state, QR payloads, or public verification responses.
- **Midnight as ZK Witness & Selective Disclosure Layer**
  - Compact circuits (`compactc`) verify private witness knowledge (such as a normalized identifier and `subject_secret_salt` matching `id_commitment`) and expose only explicitly permitted `disclose()` outputs.
- **Immutable Internal Subject ID (`subject_uuid`)**
  - Primary identity records bind to an internal `subject_uuid` rather than a NIC or Passport number, supporting transitions across old 9-digit NICs, new 12-digit NICs, and renewed passports.
- **Two-Tier Issuer Governance & Maker-Checker**
  - Separates Tier 1 (`STATE` / `ACCREDITED`) institutions from Tier 2 (`COMMUNITY`) issuers, enforces Clerk vs. Registrar RBAC (blocking self-approval), and manages Maker-Checker batch states (`DRAFT` -> `APPROVED` -> `ANCHORED`).
- **Certificate Immutability & Revocation Semantics**
  - Issued credentials are never mutated in place; corrections follow a revoke and re-issue flow (`ACTIVE` -> `REVOKED` with `revocation_reason` and `superseded_by_cert_id`).
- **Key Validity Windows & Append-Only Audit Logs**
  - Signing keys are checked against `valid_from`, `valid_to`, and `revoked_at` timestamps, and `audit_logs` enforces append-only semantics via database triggers and repository invariants.

---

## Dual-Chain & Storage Overview

```text
+-------------------------------------------------------------------------+
|                          OFF-CHAIN / CLIENT LAYER                       |
|  * Identity & KYC Service (SL NIC & Passport validation + Vault/KMS)    |
|  * Citizen Wallet (Lace) + Local Midnight Proof Server (Private State)  |
|  * PostgreSQL (Domain State & Audit Trail) + S3/MinIO (PDF/JSON)        |
+------------------+--------------------------------------+---------------+
                   | ZK Proofs & Selective Disclosure     | Public Anchors
                   v                                      v
+----------------------------------+    +---------------------------------+
|         MIDNIGHT NETWORK         |    |            CARDANO              |
|  * Compact Smart Contracts       |◄──►|  * Authorized Issuer Registry   |
|  * Private Witness Verification  |    |  * Public Merkle Roots (Batches) |
|  * Salted id_commitment Binding  |    |  * Revocation & Auditability    |
|  * Selective Disclosure Proofs   |    |                                 |
+----------------------------------+    +---------------------------------+
```

---

## Repository Structure

- `contracts/midnight/` - Midnight Compact smart contract (`id_commitment.compact`) for private witness verification and selective disclosure, plus deterministic witness fixture tests.
- `packages/core/src/types.ts` - Shared domain types, enums, and `DomainError` definitions.
- `packages/core/src/canonical.ts` - Canonical credential serialization and SHA-256 `payload_hash` computation.
- `packages/core/src/merkle.ts` - Deterministic binary Merkle tree construction and proof generation/verification.
- `packages/core/src/artifact-qr.ts` - Signed JSON/PDF credential bundle generation, `https://verify.sannasa.lk/c/<cert_id>` QR/URL metadata, and artifact URI helpers.
- `packages/core/src/public-verifier.ts` - Public verification by certificate ID or uploaded JSON/PDF artifact, key window validation, status evaluation, and audit logging.
- `packages/core/src/identity-commitment.ts` - Sri Lankan old (9-digit + V/X) and new (12-digit) NIC and Passport validation/normalization, plus domain-separated salted `id_commitment` derivation.
- `packages/core/src/identity-vault.ts` - `subject_uuid` provisioning, KMS/Vault AES-256-GCM envelope encryption, blind indexing, and multi-identifier linking.
- `packages/core/src/governance-service.ts` - Clerk vs. Registrar RBAC, Tier 1 (`STATE` / `ACCREDITED`) vs. Tier 2 (`COMMUNITY`) issuer boundaries, Maker-Checker batch state machine (`DRAFT` -> `APPROVED` -> `ANCHORED`), certificate immutability guards, `REVOKED` + `superseded_by_cert_id` re-issuance, and append-only `audit_logs`.
- `packages/core/src/governance-persistence.ts` - PostgreSQL persistence (`PostgresGovernanceRepository`) for governance batches, certificates, and audit logs.
- `packages/core/src/governance-controller.ts` - Request orchestration and HTTP error/action mapping (`GovernanceApiController`).
- `packages/core/src/index.ts` - Public barrel exports for `packages/core`.
- `packages/core/test/` - Deterministic unit tests for canonicalization, Merkle proofs, artifacts/QR bundles, public verification, identity commitments, envelope-encrypted vault operations, and RBAC/Maker-Checker/revocation invariants.
- `packages/midnight-client/` - Lace (`window.midnight.mnLace`), `@meshsdk/midnight-setup`, and Midnight.js client wrapper with user consent checks, deterministic offline mock adapter, and proof-server integration tests.
- `packages/cardano-anchor/` - Cardano trust anchor client, MeshJS and Lucid Evolution adapters, domain-separated Merkle proof checks, issuer key validity windows, batch root anchoring, and revocation checks.
- `scripts/verify-compact.mjs` - Script to compile the Compact contract when `compactc`/`compact` is installed and run compiled test suites.
- `infra/db/schema.sql` - Baseline PostgreSQL schema, foreign keys, constraints, and immutability / append-only triggers.
- `infra/db/verify-schema.test.ts` - Static SQL invariant checks and live PostgreSQL integration tests (`DATABASE_URL`).
- `infra/ci/` & `.github/workflows/ci.yml` - CI workflow and workflow verification tests for type-checking, linting, unit tests, circuit checks, and integration checks.
- `docker-compose.yml` - Local service definitions with `core` and `zk` profiles.

---

## Development & Test-Driven Workflow

This project follows test-driven development (TDD): write unit tests and edge-case assertions first using deterministic fixtures and fixed clocks/inputs without hitting live external networks during unit runs, then implement the minimal code to pass them.

> **Current Runtime Status:** There is no runnable web app server (`apps/web`) launched in the repository yet; workflows are currently developed and verified via Docker services, `npx tsc`, and `node --test`.

### Local Services with Docker

Start the core local services (`postgres`, `minio`, `vault`) using the `core` profile:

```powershell
docker compose --profile core up -d
```

To also start the Midnight proof server when working on zero-knowledge flows (`zk` profile):

```powershell
docker compose --profile zk up -d
```

Check service status or stop containers when finished:

```powershell
docker compose ps
docker compose down
```

### Compile & Run Tests

```powershell
npx tsc
node --test `
  dist/packages/core/test/canonical-and-merkle.test.js `
  dist/packages/core/test/artifact-qr.test.js `
  dist/packages/core/test/public-verifier.test.js `
  dist/packages/core/test/identity-commitment.test.js `
  dist/packages/core/test/identity-vault.test.js `
  dist/packages/core/test/rbac-maker-checker-revocation.test.js `
  dist/contracts/midnight/test/id-commitment-circuit.test.js `
  dist/packages/midnight-client/test/midnight-client.test.js `
  dist/packages/midnight-client/test/midnight-proof-server.integration.test.js `
  dist/packages/cardano-anchor/test/cardano-anchor.test.js `
  dist/packages/cardano-anchor/test/cardano-testnet.integration.test.js `
  dist/infra/db/verify-schema.test.js `
  dist/infra/ci/verify-ci-workflow.test.js
```

### Live PostgreSQL Schema Verification (Docker)

```powershell
docker compose --profile core up -d postgres
docker exec sannasa-postgres psql -U postgres -d postgres -c "DROP DATABASE IF EXISTS sannasa_dev WITH (FORCE);"
docker exec sannasa-postgres psql -U postgres -d postgres -c "CREATE DATABASE sannasa_dev;"
Get-Content infra/db/schema.sql -Raw | docker exec -i sannasa-postgres psql -U postgres -d sannasa_dev
$env:DATABASE_URL="postgresql://postgres:postgres@localhost:5432/sannasa_dev"
npx tsc
node --test dist/infra/db/verify-schema.test.js
```

---

## Roadmap

1. **Cryptographic Core, Schema Baseline & Public Verifier** - Canonical hashing, Merkle trees/proofs, baseline PostgreSQL schema & triggers, signed JSON/PDF + QR bundles, public verification flow, and CI.
2. **Identity Vault & Sri Lankan NIC / Passport Engine** - `subject_uuid` provisioning, old/new Sri Lankan NIC and Passport validation/normalization, envelope encryption, and salted `id_commitment` derivation.
3. **Midnight Compact Contract & Cardano Anchoring** - Compact circuit witness verification and selective disclosure, local Midnight Proof Server + Lace integration, and Cardano Merkle root anchoring / issuer registry / revocation checks.
4. **Institutional Maker-Checker, Revocation & Full Portal Hardening** - Clerk/Registrar RBAC, `DRAFT` -> `APPROVED` -> `ANCHORED` batch workflow, bulk issuance, `REVOKED` + `superseded_by_cert_id` re-issuance, Issuer/Holder/Verifier UIs, and end-to-end hardening.

---

## License

Licensed under the Apache License, Version 2.0.