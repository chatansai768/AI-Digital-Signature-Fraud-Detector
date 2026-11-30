/**
 * auditService.js — Phase 7: Centralized Audit Service
 *
 * Provides two functions used throughout the backend:
 *
 *   recordAuditEvent(opts)       — append a new tamper-evident entry to the
 *                                  per-user SHA-256 hash chain.
 *
 *   verifyUserAuditChain(userId) — traverse every entry for a user and verify
 *                                  that the hash chain is intact.
 *
 * SECURITY CONSTRAINTS (enforced here, not at call sites):
 *   • Never stores Authorization headers, cookies, JWT tokens, passwords,
 *     password hashes, private keys, or encryptedPrivateKey values.
 *   • ipAddress is taken from req.ip (Express trust-proxy-aware) or the
 *     X-Forwarded-For header; it is truncated to 64 chars.
 *   • userAgent is truncated to 200 chars.
 *
 * FAULT TOLERANCE:
 *   recordAuditEvent() NEVER throws to the caller.  If saving fails (e.g.
 *   hash collision on entryHash, DB timeout), it logs a server-side warning
 *   and resolves silently so the core request still returns a response.
 *   Callers should NOT await recordAuditEvent() on non-critical paths; they
 *   SHOULD await it when the core business logic has already succeeded and the
 *   audit record must be persisted before responding.
 */

import crypto   from 'crypto';
import AuditLog from '../models/AuditLog.js';

// ─── Internal helpers ─────────────────────────────────────────────────────────

/**
 * Extract safe request metadata — never sensitive headers.
 * Returns an object with ipAddress and userAgent strings (or null).
 */
const extractRequestMeta = (req) => {
    if (!req) return { ipAddress: null, userAgent: null };

    // Express sets req.ip correctly when trust proxy is configured.
    // Fall back to X-Forwarded-For header (first IP in the list).
    const forwarded = req.headers?.['x-forwarded-for'];
    const rawIp = req.ip
        || (typeof forwarded === 'string' ? forwarded.split(',')[0].trim() : null)
        || null;

    const ipAddress  = rawIp  ? String(rawIp).slice(0, 64)  : null;
    const userAgent  = req.headers?.['user-agent']
        ? String(req.headers['user-agent']).slice(0, 200)
        : null;

    return { ipAddress, userAgent };
};

/**
 * Build the canonical JSON payload used for entryHash computation.
 * Field order is deterministic (alphabetical within the object).
 *
 * IMPORTANT: This exact object structure must be reproduced identically in
 * verifyUserAuditChain() when re-computing the hash for verification.
 */
const buildHashPayload = ({
    sequence,
    userId,
    documentId,
    signatureId,
    action,
    outcome,
    details,
    metadata,
    timestamp,   // ISO string of createdAt
    previousHash
}) => JSON.stringify({
    action,
    details,
    documentId:  documentId  ? documentId.toString()  : null,
    metadata: {
        candidateFileName:  metadata?.candidateFileName  ?? null,
        ipAddress:          metadata?.ipAddress          ?? null,
        originalName:       metadata?.originalName       ?? null,
        sha256Hash:         metadata?.sha256Hash         ?? null,
        signatureAlgorithm: metadata?.signatureAlgorithm ?? null,
        userAgent:          metadata?.userAgent          ?? null
    },
    outcome,
    previousHash,
    sequence,
    signatureId: signatureId ? signatureId.toString() : null,
    timestamp,
    userId: userId.toString()
});

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Append a new tamper-evident audit entry for a user.
 *
 * @param {object} opts
 * @param {string|ObjectId} opts.userId       — Required. The authenticated user.
 * @param {string|ObjectId} [opts.documentId] — The document involved (if any).
 * @param {string|ObjectId} [opts.signatureId]— The signature record involved (if any).
 * @param {string}          opts.action       — Action enum value.
 * @param {string}          opts.outcome      — 'SUCCESS' | 'FAILURE' | 'TAMPERED'.
 * @param {string}          opts.details      — Human-readable event summary.
 * @param {object}          [opts.metadata]   — Extra structured fields.
 * @param {object}          [opts.req]        — Express request (for ip/userAgent).
 *
 * @returns {Promise<AuditLog|null>} The saved document, or null on error.
 */
export const recordAuditEvent = async ({
    userId,
    documentId  = null,
    signatureId = null,
    action,
    outcome,
    details,
    metadata    = {},
    req         = null
}) => {
    try {
        // 1. Extract safe request context
        const { ipAddress, userAgent } = extractRequestMeta(req);

        // 2. Find the user's most recent entry to get previousHash & sequence
        const lastEntry = await AuditLog
            .findOne({ userId })
            .sort({ sequence: -1 })
            .select('sequence entryHash')
            .lean();

        const sequence     = (lastEntry?.sequence || 0) + 1;
        const previousHash = lastEntry?.entryHash || '0'.repeat(64);

        // 3. Use an explicit timestamp so the value in the payload matches
        //    what will be persisted in the createdAt field.
        const createdAt = new Date();
        const timestamp = createdAt.toISOString();

        // 4. Build the safe metadata object (never includes secrets)
        const safeMetadata = {
            originalName:       metadata.originalName       ?? null,
            candidateFileName:  metadata.candidateFileName  ?? null,
            sha256Hash:         metadata.sha256Hash         ?? null,
            signatureAlgorithm: metadata.signatureAlgorithm ?? null,
            ipAddress,
            userAgent
        };

        // 5. Compute the deterministic SHA-256 entryHash
        const payload = buildHashPayload({
            sequence,
            userId,
            documentId,
            signatureId,
            action,
            outcome,
            details,
            metadata: safeMetadata,
            timestamp,
            previousHash
        });
        const entryHash = crypto.createHash('sha256').update(payload).digest('hex');

        // 6. Persist the new audit entry
        const entry = new AuditLog({
            userId,
            documentId,
            signatureId,
            action,
            outcome,
            details,
            metadata: safeMetadata,
            previousHash,
            entryHash,
            sequence,
            createdAt
        });

        await entry.save();
        return entry;

    } catch (err) {
        // Audit failure must NEVER break the core user response.
        // Log server-side only; never expose to the client.
        console.warn('[auditService] recordAuditEvent failed:', err.message);
        return null;
    }
};

/**
 * Verify the cryptographic hash chain for all audit entries of a user.
 *
 * Fetches every entry ordered by sequence ASC and re-computes the entryHash
 * for each.  Returns a result object indicating whether the chain is intact
 * and, if not, which sequence number first shows a discrepancy.
 *
 * @param {string|ObjectId} userId
 * @returns {Promise<{
 *   valid:            boolean,
 *   totalEntries:     number,
 *   brokenAtSequence: number|null,
 *   message:          string
 * }>}
 */
export const verifyUserAuditChain = async (userId) => {
    // Fetch all entries for this user, ordered oldest-first
    const entries = await AuditLog
        .find({ userId })
        .sort({ sequence: 1 })
        .lean();

    const totalEntries = entries.length;

    if (totalEntries === 0) {
        return {
            valid:            true,
            totalEntries:     0,
            brokenAtSequence: null,
            message:          'No audit entries found for this user.'
        };
    }

    let expectedPreviousHash = '0'.repeat(64);

    for (let i = 0; i < entries.length; i++) {
        const entry = entries[i];
        const expectedSequence = i + 1;

        // Check 1: Sequence must be strictly consecutive
        if (entry.sequence !== expectedSequence) {
            return {
                valid:            false,
                totalEntries,
                brokenAtSequence: expectedSequence,
                message:
                    `Audit chain broken: expected sequence ${expectedSequence}, ` +
                    `found ${entry.sequence}. An entry may have been deleted.`
            };
        }

        // Check 2: previousHash must match the preceding entry's entryHash
        if (entry.previousHash !== expectedPreviousHash) {
            return {
                valid:            false,
                totalEntries,
                brokenAtSequence: entry.sequence,
                message:
                    `Audit chain broken at entry #${entry.sequence}: ` +
                    `previousHash mismatch. Database record may have been tampered with.`
            };
        }

        // Check 3: Re-compute the entryHash and compare with the stored value
        const payload = buildHashPayload({
            sequence:    entry.sequence,
            userId:      entry.userId,
            documentId:  entry.documentId,
            signatureId: entry.signatureId,
            action:      entry.action,
            outcome:     entry.outcome,
            details:     entry.details,
            metadata:    entry.metadata,
            timestamp:   new Date(entry.createdAt).toISOString(),
            previousHash: entry.previousHash
        });
        const recomputedHash = crypto.createHash('sha256').update(payload).digest('hex');

        if (recomputedHash !== entry.entryHash) {
            return {
                valid:            false,
                totalEntries,
                brokenAtSequence: entry.sequence,
                message:
                    `Audit chain broken at entry #${entry.sequence}: ` +
                    `stored entryHash does not match the recomputed hash. ` +
                    `This entry's data has been tampered with.`
            };
        }

        // Chain is intact up to this entry — advance the expected previousHash
        expectedPreviousHash = entry.entryHash;
    }

    return {
        valid:            true,
        totalEntries,
        brokenAtSequence: null,
        message:          `Audit log chain verified — all ${totalEntries} entries are intact.`
    };
};
