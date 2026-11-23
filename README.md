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
