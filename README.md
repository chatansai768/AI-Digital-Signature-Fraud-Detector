# AI-Based Digital Signature Fraud Detector

## Overview
This is a final-year B.Tech Computer Science research project.
The system combines cryptographic digital signatures (RSA & SHA-256) with AI-based behavioral anomaly detection (Isolation Forest) to secure document integrity and monitor potentially compromised signing keys.

### Important Research Context
The AI subsystem detects *behavioral anomalies* in document signing behavior (e.g., suspicious IP, abnormal time of day, unusual frequency). It outputs a risk score and generates an alert of "Potential signing-key misuse". It does *not* claim definitive proof of fraud. Human administrators investigate these alerts.

## Project Structure
- `frontend/`: React + Vite application
- `backend/`: Node.js + Express API handling authentication, document uploads, and cryptographic signing
- `ml-service/`: Python + FastAPI microservice hosting the scikit-learn Isolation Forest model
- `docs/`: System architecture and research documents

## Phases
* **Phase 1**: Project Structure Setup (Current)
* **Phase 2**: User Authentication
* **Phase 3**: Document Upload
* **Phase 4**: SHA-256 Hashing
* **Phase 5**: RSA Signing
* **Phase 6**: Signature Verification & Tamper Detection
* **Phase 7**: MongoDB Signing History
* **Phase 8**: Isolation Forest Anomaly Detection
* **Phase 9**: Risk Scoring
* **Phase 10**: Alerts and Reports
* **Phase 11**: Admin Dashboard
* **Phase 12**: Testing and Security
* **Phase 13**: Research Experiments & Paper Results


---

## Phase 5 — RSA Digital Signature Creation

### What is RSA?

RSA (Rivest–Shamir–Adleman) is a widely-used public-key cryptographic algorithm. It is based on the mathematical difficulty of factoring the product of two large prime numbers.

### Why RSA?

RSA is used in this project to create a **digital signature** — a cryptographic proof that a specific document was processed by the holder of a specific private key at a specific time. If even one byte of the document changes after signing, the signature will fail verification.

### Private Key vs Public Key

| Key | Purpose | Who holds it |
|-----|---------|-------------|
| **Private key** | Creates the signature (signs) | The user — kept secret, never shared |
| **Public key** | Verifies the signature | Stored on the server; used in Phase 6 |

### Key Generation

- **Algorithm:** RSA-2048 (2048-bit modulus)
- **Encoding:** PEM (SPKI for public key, PKCS#8 for private key)
- **Library:** Node.js built-in `crypto` module — no extra package
- **Storage:** One key pair per user, stored in MongoDB in the `userkeys` collection
- **Private key at rest:** Encrypted with **AES-256-GCM** using a server-side `KEY_ENCRYPTION_SECRET` from `.env`. Each encryption uses a fresh random 12-byte IV with a 16-byte authentication tag, stored as a single Base64 envelope.

### How PDF Signing Works

1. User clicks **Sign Document** on an uploaded PDF.
2. Backend reads the **actual PDF bytes** from `backend/uploads/`.
3. Backend rehashes the bytes (SHA-256) and compares with the Phase-4 stored hash.
4. Backend retrieves or generates the user's RSA key pair.
5. Backend decrypts the private key into memory (never persisted).
6. Backend creates an **RSA-PSS signature** over the raw PDF bytes using `crypto.sign()` with SHA-256.
7. The signature (Base64, 344 chars = 256 bytes for RSA-2048) is stored in MongoDB.
8. An internal self-verification step is run before saving — if it fails, signing is aborted.
9. The signing result (no private key) is returned to the frontend.

### Signature Storage

Each signing event creates a document in the `signatures` MongoDB collection containing:
- Document reference, user reference
- SHA-256 hash of the signed bytes
- Base64 RSA-PSS signature
- Public key PEM (for Phase 6 verification)
- Algorithm metadata (RSA-PSS / SHA-256 / RSA_PKCS1_PSS_PADDING / 2048 bits)
- Status and timestamp

### Private Key Security

- Private keys are **never** returned to the frontend.
- Private keys are **never** logged.
- Private keys are **never** committed to Git (`.gitignore` covers `*.pem`, `*.key`).
- Encrypted using AES-256-GCM; key derivation from `KEY_ENCRYPTION_SECRET` env variable.
- Raw PEM exists in memory only during the signing operation.

### Testing

The automated self-test (`backend/selfTest.mjs`) covers:
1. RSA key pair generation
2. AES-256-GCM encrypt/decrypt round-trip
3. RSA-PSS signature creation (256 bytes = RSA-2048 correct)
4. Cryptographic self-verification against original bytes
5. Different document → different signature
6. Second document signature verifies independently
7. Tampered bytes → verification returns false
8. Wrong public key → verification returns false
9. Metadata constants validation

**Result: 11/11 tests passed.**

### New API Endpoint

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST` | `/api/signing/:documentId` | JWT cookie | Create RSA-PSS signature for a document |
| `GET`  | `/api/signing/:documentId` | JWT cookie | Retrieve existing signature record |

### Scope Limitations (Phase 5)

This phase implements **creation only**. The following belong to later phases:
- Phase 6: Signature verification UI and document-tampering detection
- Phase 7: Signing history dashboard
- Phase 8: AI / Isolation Forest anomaly detection
- Phase 9: Risk scoring, alerts, admin dashboard


---

## Phase 6 — RSA Digital Signature Verification & Document Tampering Detection

### Overview

Phase 6 adds the ability to **verify** a previously signed document and **detect document tampering**. Two distinct verification flows are implemented:

1. **Stored document verification** — verify the original PDF that is still on the server against its stored RSA-PSS signature.
2. **Candidate PDF tampering detection** — upload any PDF and check whether it matches the stored signature. This tells you instantly whether the uploaded file has been modified since the original was signed.

### Why Two Checks Are Performed

Both a **SHA-256 hash comparison** AND an **RSA-PSS cryptographic verification** are run for every verification request:

| Check | What it proves | Speed |
|-------|---------------|-------|
| SHA-256 hash comparison | Byte-level identity — any change to the file content produces a completely different hash | Very fast |
| RSA-PSS `crypto.verify()` | The signature was produced by the holder of the matching private key — proves origin authentication | Fast |

Together they provide:
- **Content integrity** — the bytes have not changed since signing.
- **Origin authentication** — the signature was created with this user's private key.

Both must pass for the verdict to be **VALID**. If either fails, the verdict is **TAMPERED**.

### Verification Logic (rsaKeyService.js)

```
verifyDocumentBuffer(fileBuffer, signatureB64, publicKeyPem, expectedSha256Hash)
  │
  ├─ Step 1: Compute SHA-256 of fileBuffer
  ├─ Step 2: Compare currentSha256 === expectedSha256Hash  → hashMatch
  ├─ Step 3: crypto.verify(RSA_PKCS1_PSS_PADDING, saltLength:32)  → cryptoSignatureValid
  │          (wrapped in try/catch — malformed Base64 or wrong key returns false cleanly)
  └─ Step 4: verified = hashMatch && cryptoSignatureValid
             status   = verified ? 'VALID' : 'TAMPERED'

Returns: { verified, status, hashMatch, cryptoSignatureValid, originalSha256, currentSha256 }
```

**Important:** Verification uses only the **public key** (stored in MongoDB). The encrypted private key is never read, decrypted, or touched during verification.

### Stored Document Verification vs. Candidate Upload Verification

| Feature | POST /stored/:documentId | POST /upload/:documentId |
|---------|--------------------------|--------------------------|
| Which PDF is verified | The original PDF stored on disk at signing time | Any PDF uploaded by the user |
| PDF source | Read from `backend/uploads/` | Received in `req.file.buffer` (multer memory storage) |
| File written to disk | No new file | No (memory only — no temp files) |
| Original PDF overwritten | Never | Never |
| Signature record mutated | `lastVerifiedAt` + `lastVerificationStatus` updated | Never mutated |
| Use case | Confirm original doc is still valid | Check if a document has been tampered with |

### New Files Created

| File | Description |
|------|-------------|
| `backend/services/rsaKeyService.js` | Added `verifyDocumentBuffer()` export (Phase 5+6 combined) |
| `backend/controllers/verificationController.js` | `verifyStoredDocument` and `verifyCandidatePdf` controller functions |
| `backend/routes/verificationRoutes.js` | Multer memory-storage upload + route definitions |
| `backend/testPhase6.mjs` | 8 automated cryptographic self-tests |

### Files Modified

| File | Change |
|------|--------|
| `backend/models/Signature.js` | Added `lastVerifiedAt` (Date) and `lastVerificationStatus` (enum: UNVERIFIED/VALID/TAMPERED) |
| `backend/server.js` | Imported and mounted `verificationRoutes` at `/api/verification` |
| `frontend/src/pages/Dashboard.jsx` | Added `VerificationResult` component, Verify button on `DocumentCard`, `TamperingDetection` panel |
| `frontend/src/index.css` | Added Phase 6 CSS classes for verification results |

### New API Endpoints

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST` | `/api/verification/stored/:documentId` | JWT cookie | Verify the original stored PDF. Returns VALID or TAMPERED + hash/crypto details. Updates `lastVerifiedAt` and `lastVerificationStatus` on the Signature record. |
| `POST` | `/api/verification/upload/:documentId` | JWT cookie | Upload a candidate PDF (`candidatePdf` field, multipart/form-data). Verifies it against the stored signature. Never overwrites original. |

### Database Changes

The `signatures` collection now has two additional fields per document:

```js
lastVerifiedAt:         Date    // set on each POST /stored/:documentId call
lastVerificationStatus: String  // 'UNVERIFIED' | 'VALID' | 'TAMPERED'
```

Existing Phase 5 documents default to `UNVERIFIED` without migration.

### Frontend Changes

**DocumentCard** — each signed document card now shows:
- A **🔍 Verify Signature** button that calls `POST /api/verification/stored/:documentId`.
- A colour-coded **VerificationResult** panel beneath the button showing:
  - Verdict badge: `✓ VALID — Authentic & Unmodified` (green) or `✗ TAMPERED — SIGNATURE INVALID` (red).
  - SHA-256 original vs current comparison.
  - RSA-PSS cryptographic check pass/fail indicator.
  - Full metadata table: signatureId, algorithm, key size, signedAt, verifiedAt.

**Tampering Detection panel** (bottom of Dashboard):
- Dropdown of all signed documents.
- File input to upload a candidate PDF.
- **Check for Tampering** button → `POST /api/verification/upload/:documentId`.
- Same `VerificationResult` display with candidate filename shown.

### Automated Test Results

```
═══ Phase 6 Verification Self-Tests ═════════════════════

Test 1: Valid verification (unmodified PDF)
  ✓  verified=true, status=VALID, hashMatch=true, cryptoSignatureValid=true

Test 2: 1-byte tampered PDF
  ✓  1-byte modification detected: verified=false, status=TAMPERED, hashMatch=false, cryptoSignatureValid=false

Test 3: Wrong public key
  ✓  Wrong key → verified=false, cryptoSignatureValid=false (hashMatch=true because bytes unchanged)

Test 4: Corrupted Base64 signature (no crash)
  ✓  Corrupted signature handled cleanly — no crash, verified=false

Test 5: Empty signature string (no crash)
  ✓  Empty signature handled cleanly

Test 6: Output shape validation
  ✓  All required fields present: verified, status, hashMatch, cryptoSignatureValid, originalSha256, currentSha256

Test 7: Completely different PDF bytes
  ✓  Different document correctly identified as TAMPERED

Test 8: Two documents, each with their own valid signature
  ✓  Doc1 valid, Doc2 valid, cross-verification correctly fails

═══════════════════════════════════════════════════════════
  PASSED: 8   FAILED: 0
═══════════════════════════════════════════════════════════
```

**Run the tests yourself:**
```bash
cd backend
node testPhase6.mjs
```

### How to Manually Test End-to-End

1. Start backend: `cd backend && npm run dev`
2. Start frontend: `cd frontend && npm run dev`
3. Log in and upload a PDF document.
4. Click **Sign Document** — wait for the signing result.
5. Click **🔍 Verify Signature** — expect: `✓ VALID — Authentic & Unmodified`.
6. In the **Tampering Detection** panel, select the same signed document and upload the SAME PDF → `VALID`.
7. Open the PDF in a text editor, change one character, save → upload the modified file → `✗ TAMPERED`.
8. Check MongoDB `signatures` collection: `lastVerificationStatus` should now be `'VALID'` and `lastVerifiedAt` should be set.

### Scope Limitations (Phase 6)

This phase implements **cryptographic verification only**. The following belong to later phases:
- **Phase 7:** Full signing history dashboard and audit log
- **Phase 8:** Isolation Forest AI — behavioral anomaly detection
- **Phase 9:** Risk scoring and signing-pattern analysis
- **Phase 10:** Alerts, reports, and admin dashboard


## Phase 8 — Isolation Forest AI Anomaly Detection, Risk Scoring & Security Alerts

### Overview

Phase 8 adds a per-user behavioral risk assessment to the dashboard. The backend builds an activity profile from the Phase 7 append-only audit log and sends it to the Python Isolation Forest service. The dashboard displays the latest risk score, classification, feature values, explanation reasons, and security alerts.

The assessment uses these eight features:

| Feature | Activity window |
|---------|-----------------|
| Events and signatures | Last hour |
| Tampering events, failure ratio, off-hours ratio | Last 24 hours |
| Unique IP addresses and user agents | Last 24 hours |
| Minimum time between events | Last 24 hours |

The Isolation Forest is trained on synthetic normal sessions. If the Python service is unavailable, the backend uses a deterministic local heuristic so risk evaluation and alerting remain available. Direct tampering detections are elevated to HIGH risk. Assessments and alerts are stored per user; alerts can be acknowledged from the dashboard.

### Dashboard and API

The Phase 8 dashboard provides:

- **Run AI Risk Scan** to request an immediate assessment.
- Risk score (0–100), LOW/MEDIUM/HIGH badge, anomaly classification, engine, features, and reasons.
- An alert list showing severity, status, trigger, and explanation, with an acknowledge action for open alerts.
- Automatic risk and alert refresh after signing or document verification/tampering checks.

The authenticated endpoints are mounted under `/api/anomaly`:

| Method | Endpoint | Purpose |
|--------|----------|---------|
| `GET` | `/status` | Latest assessment and count of open alerts |
| `POST` | `/evaluate` | Run and save a new risk assessment |
| `GET` | `/alerts` | List the user's latest security alerts |
| `PATCH` | `/alerts/:alertId/acknowledge` | Acknowledge one of the user's open alerts |

Risk scores are behavioral indicators for human review; they are not definitive proof of fraud.
