/**
 * Signature.js — Mongoose model for RSA digital-signature records (Phase 5)
 *
 * Each document in this collection represents ONE signing event: a specific
 * user signed a specific uploaded document at a specific time.
 *
 * Fields stored here are intentionally sufficient for Phase 6 verification:
 *   - documentId   → locates the original PDF bytes in backend/uploads/
 *   - signedBy     → identifies whose key was used
 *   - sha256Hash   → document fingerprint at time of signing
 *   - signatureB64 → the RSA-PSS signature (Base64)
 *   - publicKeyPem → the public key needed to verify the signature in Phase 6
 *   - algorithm metadata → so Phase 6 uses the same parameters
 *
 * SECURITY NOTE:
 *   The encrypted private key is NOT stored here.  It is stored on the
 *   User document (via the UserKey model / User.encryptedPrivateKey field).
 *   This collection never contains private-key material.
 */

import mongoose from 'mongoose';

const signatureSchema = new mongoose.Schema(
    {
        // Which uploaded document was signed
        documentId: {
            type:     mongoose.Schema.Types.ObjectId,
            ref:      'Document',
            required: true,
            index:    true
        },

        // Which authenticated user performed the signing
        signedBy: {
            type:     mongoose.Schema.Types.ObjectId,
            ref:      'User',
            required: true,
            index:    true
        },

        // SHA-256 content fingerprint of the document bytes at signing time.
        // Phase 6 will rehash the stored file and compare with this value
        // before verifying the RSA signature.
        sha256Hash: {
            type:     String,
            required: true
        },

        // RSA-PSS signature over the raw PDF bytes, Base64-encoded.
        // This is what Phase 6 will pass to crypto.verify().
        signatureB64: {
            type:     String,
            required: true
        },

        // Public key in PEM / SPKI format.
        // Stored here so Phase 6 can verify even if the user key record
        // changes in the future.
        publicKeyPem: {
            type:     String,
            required: true
        },

        // ── Algorithm metadata (kept for auditability and Phase 6) ──────────

        signatureAlgorithm: {
            type:    String,
            default: 'RSA-PSS'
        },

        hashAlgorithm: {
            type:    String,
            default: 'SHA-256'
        },

        paddingScheme: {
            type:    String,
            default: 'RSA_PKCS1_PSS_PADDING'
        },

        rsaKeySize: {
            type:    Number,
            default: 2048
        },

        // Human-readable status (future phases may add REVOKED, etc.)
        status: {
            type:    String,
            enum:    ['SIGNED', 'REVOKED'],
            default: 'SIGNED'
        },

        // ── Phase 6: Verification tracking ──────────────────────────────────
        // Updated each time POST /api/verification/stored/:documentId is called.
        // Null by default so Phase 5 records remain fully compatible — no migration needed.

        lastVerifiedAt: {
            type:    Date,
            default: null
        },

        lastVerificationStatus: {
            type:    String,
            enum:    ['UNVERIFIED', 'VALID', 'TAMPERED'],
            default: 'UNVERIFIED'
        }
    },
    {
        timestamps: true   // createdAt = signing timestamp
    }
);

const Signature = mongoose.model('Signature', signatureSchema);
export default Signature;

