/**
 * AuditLog.js — Phase 7: Tamper-Evident Audit Log Data Model
 *
 * Each document in this collection represents ONE security-relevant event:
 * a login, document upload, key generation, signing event, verification, or
 * tampering detection.
 *
 * TAMPER-EVIDENCE DESIGN:
 *   Every entry records the SHA-256 `entryHash` of the PREVIOUS entry in
 *   the user's audit chain (the `previousHash` field).  This creates a
 *   blockchain-style linked chain:
 *
 *     entry #1  previousHash = '0000...0000' (genesis)
 *     entry #2  previousHash = entryHash of #1
 *     entry #3  previousHash = entryHash of #2
 *     ...
 *
 *   If ANY stored entry is modified in the database, its entryHash will no
 *   longer match what the next entry recorded as previousHash — breaking the
 *   chain at that point.  `verifyUserAuditChain()` in auditService.js detects
 *   this automatically.
 *
 * IMMUTABILITY:
 *   Mongoose pre-hooks block all update/delete operations on this collection.
 *   Entries are APPEND-ONLY.  The only way to bypass the hooks is via the
 *   native MongoDB driver (`.collection.updateOne`) — which is what the
 *   Phase 7 automated test uses to simulate an attacker with direct DB access.
 *
 * SECURITY:
 *   This model NEVER stores passwords, password hashes, JWT tokens, private
 *   keys, or encrypted key envelopes.
 */

import crypto   from 'crypto';
import mongoose from 'mongoose';

// ─── Schema ──────────────────────────────────────────────────────────────────

const auditLogSchema = new mongoose.Schema(
    {
        // Which user this event belongs to
        userId: {
            type:     mongoose.Schema.Types.ObjectId,
            ref:      'User',
            required: true,
            index:    true
        },

        // Optional: which document is involved (null for USER_LOGIN, RSA_KEY_GENERATED)
        documentId: {
            type:    mongoose.Schema.Types.ObjectId,
            ref:     'Document',
            default: null,
            index:   true
        },

        // Optional: which signature record is involved
        signatureId: {
            type:    mongoose.Schema.Types.ObjectId,
            ref:     'Signature',
            default: null
        },

        // ── Event classification ────────────────────────────────────────────
        action: {
            type:     String,
            required: true,
            enum: [
                'USER_LOGIN',
                'DOCUMENT_UPLOADED',
                'RSA_KEY_GENERATED',
                'DOCUMENT_SIGNED',
                'SIGNATURE_VERIFIED_STORED',
                'SIGNATURE_VERIFIED_CANDIDATE',
                'TAMPERING_DETECTED'
            ],
            index: true
        },

        outcome: {
            type:     String,
            required: true,
            enum:     ['SUCCESS', 'FAILURE', 'TAMPERED']
        },

        // Human-readable summary of the event (never contains secrets)
        details: {
            type:     String,
            required: true
        },

        // ── Structured metadata for Phase 8 feature extraction ───────────────
        metadata: {
            originalName:       { type: String, default: null },
            candidateFileName:  { type: String, default: null },
            sha256Hash:         { type: String, default: null },
            signatureAlgorithm: { type: String, default: null },
            ipAddress:          { type: String, default: null },
            userAgent:          { type: String, default: null }
        },

        // ── Tamper-evidence chain ────────────────────────────────────────────

        // SHA-256 entryHash of the previous audit entry for this user.
        // For the user's very first entry (sequence 1), this is '0' × 64.
        previousHash: {
            type:     String,
            required: true
        },

        // SHA-256 digest over the canonical payload of THIS entry.
        // Computed by auditService.recordAuditEvent() before saving.
        // unique: true ensures no two entries share a hash.
        entryHash: {
            type:     String,
            required: true,
            unique:   true
        },

        // Per-user monotonically increasing sequence number (1, 2, 3, …).
        // Used by verifyUserAuditChain() to detect deleted entries.
        sequence: {
            type:     Number,
            required: true
        },

        // Explicit creation timestamp (set by auditService — not auto-generated
        // — so the value used in the entryHash computation matches what is stored).
        createdAt: {
            type:      Date,
            default:   Date.now,
            immutable: true      // Mongoose 6+: prevents any update of this field
        }
    },
    {
        // We set createdAt ourselves; disable Mongoose's automatic timestamps
        // so there is no auto-updated `updatedAt` field.
        timestamps: false
    }
);

// ─── Compound indexes for fast per-user queries ───────────────────────────────

// Most-recent-first pagination (audit log viewer)
auditLogSchema.index({ userId: 1, sequence: -1 });

// Time-ordered queries
auditLogSchema.index({ userId: 1, createdAt: -1 });

// ─── Immutability hooks ───────────────────────────────────────────────────────
//
// These hooks fire when application code (including Mongoose) calls any of the
// listed operations.  They throw an error so the driver returns a rejection,
// keeping the collection strictly append-only.
//
// NOTE: Native MongoDB driver calls (e.g. collection.updateOne) BYPASS these
// hooks — which is intentional for the tamper-simulation test in testPhase7.mjs.

const IMMUTABLE_ERR =
    '[AuditLog] Audit log entries are immutable and append-only. ' +
    'Updates and deletions are not permitted.';

auditLogSchema.pre('updateOne',        function () { throw new Error(IMMUTABLE_ERR); });
auditLogSchema.pre('findOneAndUpdate', function () { throw new Error(IMMUTABLE_ERR); });
auditLogSchema.pre('updateMany',       function () { throw new Error(IMMUTABLE_ERR); });
auditLogSchema.pre('replaceOne',       function () { throw new Error(IMMUTABLE_ERR); });
auditLogSchema.pre('deleteOne',        function () { throw new Error(IMMUTABLE_ERR); });
auditLogSchema.pre('findOneAndDelete', function () { throw new Error(IMMUTABLE_ERR); });
auditLogSchema.pre('deleteMany',       function () { throw new Error(IMMUTABLE_ERR); });

// ─── Model ───────────────────────────────────────────────────────────────────

const AuditLog = mongoose.model('AuditLog', auditLogSchema);
export default AuditLog;
