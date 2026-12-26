<p align="center">
  <img src="./docs/christmas-village-final.svg" alt="QuantumSeal Christmas Animated Banner" width="100%" />
</p>

<h1 align="center">QuantumSeal — Post-Quantum Software Package Verification</h1>

<p align="center">
  <strong>Powered by Cryptora</strong> · Built for <strong>QuantumX – Nexora HKBKCE</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/NIST%20FIPS%20204-ML--DSA--44%2F65%2F87-5150FF?style=flat-square" alt="FIPS 204" />
  <img src="https://img.shields.io/badge/NIST%20FIPS%20205-SLH--DSA-5150FF?style=flat-square" alt="FIPS 205" />
  <img src="https://img.shields.io/badge/Hash-SHA3--256%20%2B%2064KB%20Merkle-16A34A?style=flat-square" alt="SHA3-256" />
  <img src="https://img.shields.io/badge/Auth%20%26%20DB-Supabase%20RLS-3AB87B?style=flat-square" alt="Supabase" />
  <img src="https://img.shields.io/badge/Client--Side-Zero%20Key%20Upload-111318?style=flat-square" alt="Zero Key Upload" />
</p>

<p align="center">
  <img src="./docs/quantumseal-typing-overview.svg" alt="QuantumSeal Animated Overview Terminal" width="92%" />
</p>

> **"QuantumSeal doesn't just tell you whether software is authentic. It identifies what changed, where it changed, and what type of attack may have occurred, using quantum-resistant digital signatures."**

---

## 1. System Architecture & Auth Flowchart

```mermaid
flowchart LR
    U[Visitor on Landing Page] -->|Clicks Feature / CTA| AG{Supabase Session?}
    AG -->|No| AUTH[/auth.html<br/>Sign In / Sign Up / Reset/]
    AUTH -->|Authenticated| DASH[/app.html#/dashboard<br/>Personalized Overview/]
    AG -->|Yes| DASH

    DASH --> K[02. Quantum Key Vault]
    DASH --> S[03. Quantum Sign]
    DASH --> V[04. Quantum Verify]
    DASH --> T[05. Trust & Security]
    DASH --> M[06. Migration Guard]
    DASH --> A[07. Attack Lab]
    DASH --> B[08. Batch & Benchmarks]
    DASH --> X[09. Tamper X-Ray]

    K -.->|Public Keys Only| SB[(Supabase + RLS)]
    S -.->|Manifest Metadata| SB
    V -.->|Verdicts & Events| SB
    T -.->|Revocations| SB
    M -.->|Policies| SB
```

---

## 2. 8-Step Verification & Tamper X-Ray Flowchart

```mermaid
flowchart TD
    IN[Uploaded Package / ZIP + .qseal Manifest] --> S1[1. Manifest Structure Check]
    S1 --> S2[2. Signature Verify<br/>context: quantumseal-v1]
    S2 --> S3[3. Public-Key Fingerprint SHA3-256]
    S3 --> S4[4. Signer Trust Store Check]
    S4 --> S5[5. Key Revocation Registry]
    S5 --> S6[6. SHA3-256 File Hash Check]
    S6 --> S7[7. Version Rollback Detection]
    S7 --> S8[8. Migration Guard Policy]

    S8 -->|All Pass| OK[AUTHENTIC]
    S8 -->|Revoked| REV[REVOKED KEY]
    S8 -->|Sig Mismatch| INV[INVALID SIGNATURE]
    S8 -->|Untrusted| UNT[UNTRUSTED SIGNER]
    S8 -->|Older Version| ROL[ROLLBACK DETECTED]
    S8 -->|Policy Violation| POL[POLICY REJECTED]
    S8 -->|Hash Mismatch| MOD[MODIFIED]

    MOD -->|Auto-Launch| XRAY[Tamper X-Ray Forensics]
    XRAY --> X1[ZIP Package File Map]
    XRAY --> X2[64 KB Chunk Tamper Heatmap]
    XRAY --> X3[Attack Classification & Severity]
    XRAY --> X4[Signed JSON / Printable Report]
```

---

## 3. Signing & Key Protection Flow

```mermaid
sequenceDiagram
    participant Dev as Publisher Browser
    participant Crypto as WebCrypto + @noble/post-quantum
    participant Vault as Local Key Vault
    participant DB as Supabase (RLS)

    Dev->>Crypto: Generate ML-DSA-65 / SLH-DSA Keypair
    Crypto-->>Vault: Store Private Key Locally (Never Uploaded)
    Dev->>DB: Save Public Key + SHA3-256 Fingerprint
    Dev->>Crypto: Export Private Key (PBKDF2-SHA256 + AES-256-GCM)
    Dev->>Crypto: Sign File / ZIP (SHA3-256 + 64KB Merkle + quantumseal-v1)
    Crypto-->>Dev: Downloadable .qseal Manifest
    Dev->>DB: Log Signed Package Metadata
```

---

## 4. Platform Modules

### Five Core Features
| # | Module | Route | Capabilities |
|---|--------|-------|--------------|
| **01** | **Quantum Key Vault** | `/dashboard/keys` | Generate `ML-DSA-44/65/87`, `SLH-DSA`, `Ed25519`, `ECDSA-P256`, `RSA-3072`; export `.qpub`; **PBKDF2-SHA256 + AES-256-GCM** encrypted private key export/import; trust & revoke |
| **02** | **Quantum Sign** | `/dashboard/sign` | Drag-and-drop files & ZIP packages (`fflate`), SHA3-256 file hash, 64 KB chunk hashes, Merkle root, optional hybrid co-signing, downloadable `.qseal` |
| **03** | **Quantum Verify** | `/dashboard/verify` | 8-step validation engine producing 7 verdicts (`AUTHENTIC`, `MODIFIED`, `INVALID SIGNATURE`, `UNTRUSTED SIGNER`, `REVOKED KEY`, `ROLLBACK DETECTED`, `POLICY REJECTED`) |
| **04** | **Trust & Security** | `/dashboard/trust` | Trusted public-key registry, compromised vs. superseded revocations, Last-Known-Good manifest storage & rollback protection |
| **05** | **Quantum Migration Guard** | `/dashboard/migration` | `VULNERABLE` / `TRANSITIONAL` / `QUANTUM-SAFE` readiness assessment, verification policy editor, hybrid upgrade workflow |

### Two Add-Ons & Unique Innovation
| # | Module | Route | Capabilities |
|---|--------|-------|--------------|
| **06** | **Attack Lab** | `/dashboard/attack-lab` | 10 live supply-chain attack simulations (Bit Flip, File Injection, Install-hook Tampering, Appended Payload, Signature Forgery, Manifest Mod, Attacker Re-sign, Revoked Key, Downgrade, Legacy Under PQC Policy) |
| **07** | **Batch & Benchmarks** | `/dashboard/analytics` | Multi-file batch verification with CSV/JSON export + live browser benchmark measurements |
| **★** | **Tamper X-Ray** | `/dashboard/tamper-xray` | ZIP file tree diff, 64 KB byte-level chunk heatmap, explainable attack classification, severity (`CRITICAL`–`LOW`), LKG diff, JSON/printable/ML-DSA-signed forensic report |

---

## 5. Supported Cryptographic Algorithms

| Algorithm | Family | Standard | Quantum-Safe | Context / Hash |
|-----------|--------|----------|--------------|----------------|
| `ML-DSA-44` | Module-Lattice | NIST FIPS 204 (Level 2) | Yes | `quantumseal-v1` / SHA3-256 |
| `ML-DSA-65` | Module-Lattice | NIST FIPS 204 (Level 3) | Yes | `quantumseal-v1` / SHA3-256 |
| `ML-DSA-87` | Module-Lattice | NIST FIPS 204 (Level 5) | Yes | `quantumseal-v1` / SHA3-256 |
| `SLH-DSA-SHA2-128f` | Stateless Hash | NIST FIPS 205 (Level 1) | Yes | `quantumseal-v1` / SHA3-256 |
| `SLH-DSA-SHAKE-128f` | Stateless Hash | NIST FIPS 205 (Level 1) | Yes | `quantumseal-v1` / SHA3-256 |
| `Ed25519` | Elliptic Curve | RFC 8032 | No (Classical) | Comparison / Hybrid |
| `ECDSA-P256` | Elliptic Curve | FIPS 186-5 | No (Classical) | Comparison |
| `RSA-3072` | Integer Factorization | PKCS#1 v1.5 (WebCrypto) | No (Classical) | Comparison |

---

## 6. Quickstart

### 1. Install Dependencies
```bash
npm install
```

### 2. Configure Supabase
1. Copy `.env.example` to `.env` and fill in your public Supabase values:
   ```env
   VITE_SUPABASE_URL=https://YOUR_PROJECT_REF.supabase.co
   VITE_SUPABASE_PUBLISHABLE_KEY=YOUR_SUPABASE_PUBLISHABLE_KEY
   ```
   *(Never expose any `sb_secret_` / `service_role` key in client-side code.)*
2. Run [`supabase/schema.sql`](./supabase/schema.sql) in your Supabase SQL Editor to create all 7 tables and Row Level Security policies.

### 3. Run Locally & Test
```bash
npm run dev
```
Open `http://localhost:5173/`. Sign in on `/auth.html`, then click **Run Hero Demo (ZIP → Tamper X-Ray)** in the dashboard to execute the full `ML-DSA-65 Keygen → Sign ZIP → Tamper → MODIFIED → Tamper X-Ray` workflow.

To build for production:
```bash
npm run build
```

---

<p align="center">
  <img src="./docs/christmas-typing-footer.svg" alt="QuantumSeal Christmas Typing Footer" width="100%" />
</p>
