/**
 * auditController.js — Phase 7: Signing History & Audit Log API
 *
 * Endpoints:
 *   GET /api/audit/signing-history  — user's signed documents summary
 *   GET /api/audit/logs             — paginated, filterable audit log entries
 *   GET /api/audit/verify-chain     — verify the integrity of the user's hash chain
 *
 * Security:
 *   All endpoints are protected by the JWT `protect` middleware.
 *   Every query is strictly scoped to req.user._id — no cross-user leakage.
 */

import AuditLog  from '../models/AuditLog.js';
import Signature from '../models/Signature.js';
import { verifyUserAuditChain } from '../services/auditService.js';

// ─── GET /api/audit/signing-history ──────────────────────────────────────────

/**
 * @desc    Get all documents signed by the authenticated user
 * @route   GET /api/audit/signing-history
 * @access  Private (JWT cookie)
 */
export const getSigningHistory = async (req, res) => {
    try {
        const signatures = await Signature
            .find({ signedBy: req.user._id })
            .populate('documentId', 'originalName fileSize createdAt status')
            .sort({ createdAt: -1 })
            .lean();

        const history = signatures.map(sig => ({
            signatureId:            sig._id,
            documentId:             sig.documentId?._id  ?? sig.documentId,
            originalName:           sig.documentId?.originalName ?? 'Unknown',
            fileSize:               sig.documentId?.fileSize     ?? null,
            documentCreatedAt:      sig.documentId?.createdAt    ?? null,
            documentStatus:         sig.documentId?.status       ?? null,
            sha256Hash:             sig.sha256Hash,
            signatureAlgorithm:     sig.signatureAlgorithm,
            hashAlgorithm:          sig.hashAlgorithm,
            rsaKeySize:             sig.rsaKeySize,
            signedAt:               sig.createdAt,
            lastVerificationStatus: sig.lastVerificationStatus ?? 'UNVERIFIED',
            lastVerifiedAt:         sig.lastVerifiedAt ?? null
        }));

        return res.json({ count: history.length, history });

    } catch (err) {
        console.error('[auditController] getSigningHistory error:', err.message);
        return res.status(500).json({ message: 'Failed to retrieve signing history.' });
    }
};

// ─── GET /api/audit/logs ─────────────────────────────────────────────────────

/**
 * @desc    Get the authenticated user's paginated and filterable audit log entries
 * @route   GET /api/audit/logs
 * @access  Private (JWT cookie)
 * @query   page    {number}  page number (default 1)
 *          limit   {number}  entries per page (default 15, max 50)
 *          action  {string}  filter by action enum value
 *          outcome {string}  filter by outcome ('SUCCESS'|'FAILURE'|'TAMPERED')
 */
export const getAuditLogs = async (req, res) => {
    try {
        // Pagination
        const page  = Math.max(1, parseInt(req.query.page,  10) || 1);
        const limit = Math.min(50, Math.max(1, parseInt(req.query.limit, 10) || 15));
        const skip  = (page - 1) * limit;

        // Build filter — always scoped to the authenticated user
        const filter = { userId: req.user._id };

        const VALID_ACTIONS = [
            'USER_LOGIN', 'DOCUMENT_UPLOADED', 'RSA_KEY_GENERATED',
            'DOCUMENT_SIGNED', 'SIGNATURE_VERIFIED_STORED',
            'SIGNATURE_VERIFIED_CANDIDATE', 'TAMPERING_DETECTED'
        ];
        const VALID_OUTCOMES = ['SUCCESS', 'FAILURE', 'TAMPERED'];

        if (req.query.action  && VALID_ACTIONS.includes(req.query.action))   filter.action  = req.query.action;
        if (req.query.outcome && VALID_OUTCOMES.includes(req.query.outcome)) filter.outcome = req.query.outcome;

        const [logs, total] = await Promise.all([
            AuditLog
                .find(filter)
                .sort({ sequence: -1 })   // most-recent first
                .skip(skip)
                .limit(limit)
                .select('-__v')
                .lean(),
            AuditLog.countDocuments(filter)
        ]);

        return res.json({
            logs,
            pagination: {
                page,
                limit,
                total,
                totalPages: Math.ceil(total / limit)
            }
        });

    } catch (err) {
        console.error('[auditController] getAuditLogs error:', err.message);
        return res.status(500).json({ message: 'Failed to retrieve audit logs.' });
    }
};

// ─── GET /api/audit/verify-chain ─────────────────────────────────────────────

/**
 * @desc    Verify the cryptographic hash-chain integrity of the user's audit logs
 * @route   GET /api/audit/verify-chain
 * @access  Private (JWT cookie)
 */
export const verifyChain = async (req, res) => {
    try {
        const result = await verifyUserAuditChain(req.user._id);
        return res.json(result);
    } catch (err) {
        console.error('[auditController] verifyChain error:', err.message);
        return res.status(500).json({ message: 'Failed to verify audit chain.' });
    }
};
