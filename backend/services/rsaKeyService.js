/**
 * rsaKeyService.js — Phase 5: RSA key management
 *
 * Responsibilities:
 *   1. Generate a 2048-bit RSA key pair per user (one-time, stored in MongoDB).
 *   2. Encrypt the private key at rest using AES-256-GCM with a server-side
 *      encryption key taken from the KEY_ENCRYPTION_SECRET env variable.
 *   3. Decrypt the private key when it is needed for signing.
 *   4. Expose the public key for future Phase 6 verification.
 *
 * IMPORTANT SECURITY NOTES
 *   - The private key is NEVER returned to the frontend.
 *   - The private key is NEVER written to logs.
 *   - KEY_ENCRYPTION_SECRET must be a 32-byte hex string (64 hex chars) stored
 *     in .env and NEVER committed to Git.
 *   - Each encryption uses a fresh random 12-byte IV (nonce) so that two
 *     encryptions of the same key produce different ciphertexts.
 *   - AES-256-GCM provides authenticated encryption: decryption will throw if
 *     the ciphertext or auth tag has been tampered with.
 *
 * WHY RSA-PSS?
 *   RSA-PSS is the modern, probabilistic RSA signature padding scheme
 *   recommended by NIST. Unlike the older PKCS#1 v1.5 scheme it is not
 *   deterministic and is not vulnerable to padding-oracle attacks.
 *
 * SCOPE (Phase 5)
 *   - Key generation  ✓
 *   - Private key encryption at rest  ✓
 *   - Signing PDF bytes  ✓
 *   - Verification is out of scope for this phase (Phase 6).
 */

import crypto from 'crypto';

// ─── Constants ──────────────────────────────────────────────────────────────

const RSA_KEY_SIZE   = 2048;         // bits — NIST minimum for new keys
const SIGN_ALGORITHM = 'SHA256';     // hash algorithm used inside RSA-PSS
const PSS_SALT_LEN   = 32;          // = SHA-256 output length in bytes

// AES-256-GCM parameters for encrypting the private key at rest
const ENC_ALGORITHM  = 'aes-256-gcm';
const IV_LENGTH      = 12;           // 96 bits recommended for GCM
const AUTH_TAG_LEN   = 16;           // 128-bit authentication tag (default)

// ─── Helpers ─────────────────────────────────────────────────────────────────

/**
 * Derive the 32-byte (256-bit) AES encryption key from KEY_ENCRYPTION_SECRET.
 * We expect the env variable to be a 64-character hex string.
 * If it is missing or malformed the server should refuse to start.
 */
const getEncryptionKey = () => {
    const secret = process.env.KEY_ENCRYPTION_SECRET;
    if (!secret || secret.length < 64) {
        throw new Error(
            '[rsaKeyService] KEY_ENCRYPTION_SECRET is missing or shorter than 64 hex characters. ' +
            'Set it in backend/.env before using signing features.'
        );
    }
    // Take the first 64 hex chars → 32 bytes
    return Buffer.from(secret.slice(0, 64), 'hex');
};

// ─── Encryption/Decryption ───────────────────────────────────────────────────

/**
 * Encrypt a PEM private-key string with AES-256-GCM.
 *
 * Returns a single Base64 string that encodes:
 *   [ 12-byte IV | 16-byte GCM auth-tag | ciphertext ]
 *
 * This "envelope" format lets us store everything needed for decryption in
 * a single MongoDB string field without needing extra schema fields.
 *
 * @param {string} privateKeyPem  — PEM-encoded private key
 * @returns {string}              — Base64-encoded envelope
 */
export const encryptPrivateKey = (privateKeyPem) => {
    const key    = getEncryptionKey();
    const iv     = crypto.randomBytes(IV_LENGTH);
    const cipher = crypto.createCipheriv(ENC_ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LEN });

    const encrypted = Buffer.concat([
        cipher.update(privateKeyPem, 'utf8'),
        cipher.final()
    ]);
    const authTag = cipher.getAuthTag();

    // Pack: IV (12) | authTag (16) | ciphertext
    return Buffer.concat([iv, authTag, encrypted]).toString('base64');
};

/**
 * Decrypt an AES-256-GCM envelope produced by encryptPrivateKey.
 * Throws if the ciphertext has been tampered with (GCM authentication failure).
 *
 * @param {string} envelope  — Base64-encoded envelope from encryptPrivateKey
 * @returns {string}         — PEM-encoded private key
 */
export const decryptPrivateKey = (envelope) => {
    const key     = getEncryptionKey();
    const raw     = Buffer.from(envelope, 'base64');

    const iv         = raw.subarray(0, IV_LENGTH);
    const authTag    = raw.subarray(IV_LENGTH, IV_LENGTH + AUTH_TAG_LEN);
    const ciphertext = raw.subarray(IV_LENGTH + AUTH_TAG_LEN);

    const decipher = crypto.createDecipheriv(ENC_ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LEN });
    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([
        decipher.update(ciphertext),
        decipher.final()     // throws on tag mismatch → tamper detection
    ]);

    return decrypted.toString('utf8');
};

// ─── Key Generation ──────────────────────────────────────────────────────────

/**
 * Generate a new RSA-2048 key pair.
 *
 * Returns:
 *   - publicKeyPem        — PEM string, safe to store and share for verification
 *   - encryptedPrivateKey — AES-256-GCM envelope (safe to store in MongoDB)
 *
 * The raw private-key PEM is kept only in memory long enough to encrypt it.
 * It is never returned from this function.
 *
 * @returns {{ publicKeyPem: string, encryptedPrivateKey: string }}
 */
export const generateRsaKeyPair = () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: RSA_KEY_SIZE,
        publicKeyEncoding:  { type: 'spki',  format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });

    return {
        publicKeyPem:        publicKey,
        encryptedPrivateKey: encryptPrivateKey(privateKey)
        // privateKey PEM is NOT returned — it stays in this scope only
    };
};

// ─── Signing ─────────────────────────────────────────────────────────────────

/**
 * Sign the raw bytes of a PDF document with RSA-PSS / SHA-256.
 *
 * The signature is computed over the actual file bytes, not over metadata,
 * the filename, or a user-supplied hash. This ensures the signature can be
 * independently verified against the original file in Phase 6.
 *
 * Returns the signature as a Base64 string so it can be stored in MongoDB
 * and transmitted as a JSON value.
 *
 * WHAT SHA-256 / RSA-PSS DOES (and does NOT) prove:
 *   ✓ The signed bytes have not changed since signing.
 *   ✓ The signing was performed by the holder of the matching private key.
 *   ✗ It does NOT prove the private key was not misused (Phase 8 — AI).
 *   ✗ It does NOT constitute legal non-repudiation without a PKI chain.
 *
 * @param {Buffer}  fileBuffer           — raw PDF bytes from disk
 * @param {string}  encryptedPrivateKey  — envelope from encryptPrivateKey()
 * @returns {string}                     — Base64-encoded RSA-PSS signature
 */
export const signDocumentBuffer = (fileBuffer, encryptedPrivateKey) => {
    // Decrypt the private key into memory — never persisted beyond this call
    const privateKeyPem = decryptPrivateKey(encryptedPrivateKey);

    const signature = crypto.sign(
        SIGN_ALGORITHM,
        fileBuffer,
        {
            key:        privateKeyPem,
            padding:    crypto.constants.RSA_PKCS1_PSS_PADDING,
            saltLength: PSS_SALT_LEN
        }
    );

    // Wipe our reference; GC will collect the string
    // (In Node.js we cannot zero-fill a string buffer directly, but limiting
    //  scope to this function is the best we can do without native addons.)
    return signature.toString('base64');
};

/**
 * Verify a signature for automated self-tests ONLY.
 * This is NOT the user-facing Phase 6 verification feature.
 *
 * @param {Buffer}  fileBuffer   — raw PDF bytes
 * @param {string}  signatureB64 — Base64 signature from signDocumentBuffer()
 * @param {string}  publicKeyPem — PEM public key
 * @returns {boolean}
 */
export const verifySelfTest = (fileBuffer, signatureB64, publicKeyPem) => {
    return crypto.verify(
        SIGN_ALGORITHM,
        fileBuffer,
        {
            key:        publicKeyPem,
            padding:    crypto.constants.RSA_PKCS1_PSS_PADDING,
            saltLength: PSS_SALT_LEN
        },
        Buffer.from(signatureB64, 'base64')
    );
};

// ─── Exported metadata constants (for use in API responses) ──────────────────

export const SIGNING_METADATA = {
    signatureAlgorithm: 'RSA-PSS',
    hashAlgorithm:      'SHA-256',
    paddingScheme:      'RSA_PKCS1_PSS_PADDING',
    rsaKeySize:         RSA_KEY_SIZE
};

