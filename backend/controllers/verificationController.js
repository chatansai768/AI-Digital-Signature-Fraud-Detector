/**
 * verificationController.js — Phase 6: RSA Digital Signature Verification
 *                              & Document Tampering Detection
 *
 * Endpoints:
 *   POST /api/verification/stored/:documentId
 *       Verify the original stored PDF against its RSA-PSS signature.
 *       Updates lastVerifiedAt / lastVerificationStatus on the Signature record.
 *
 *   POST /api/verification/upload/:documentId
 *       Accept a candidate PDF upload and verify it against a stored signature.
 *       Candidate file is read into memory then discarded — the original is NEVER
 *       overwritten and the Signature record is NEVER mutated by this endpoint.
 *
 * Security checklist:
 *   ✓ All routes protected by JWT protect middleware.
 *   ✓ Document ownership enforced: req.user._id must match document.uploadedBy
 *     and signature.signedBy.
 *   ✓ encryptedPrivateKey is never read, decrypted, or returned during verification.
 *     Verification uses only publicKeyPem.
 *   ✓ Candidate temp files cleaned up in finally blocks.
 *   ✓ Immutability: original stored PDF and original Signature fields are never
 *     overwritten during candidate upload verification.
 *   ✓ No internal stack traces, private keys, or env secrets in client responses.
 */

import fs          from 'fs';
import mongoose    from 'mongoose';

import Document    from '../models/Document.js';
import Signature   from '../models/Signature.js';
import User       from '../models/User.js';
import { verifyDocumentBuffer } from '../services/rsaKeyService.js';
import { recordAuditEvent }     from '../services/auditService.js';
import { evaluateUserRisk }     from '../services/anomalyService.js';
import { sendTamperAlertEmail } from '../services/notificationService.js';

// ─── Shared helpers ───────────────────────────────────────────────────────────

/**
 * Read the original stored PDF from disk into a Buffer.
 * Returns null if the file is missing so the caller can respond with 404.
 */
const readStoredFile = (filePath) => {
    if (!filePath || !fs.existsSync(filePath)) return null;
    return fs.readFileSync(filePath);
};

const sendCandidateTamperEmail = async ({
    userId,
    documentName,
    expectedHash,
    actualHash,
    detectedAt
}) => {
    try {
        const accountHolder = await User.findById(userId).select('name email').lean();
        if (!accountHolder?.email) {
            const reason = 'The account holder does not have a notification email address.';
            console.warn(`[verificationController] Tamper alert email was not sent: ${reason}`);
            return { attempted: true, sent: false, recipient: null, reason };
        }

        const result = await sendTamperAlertEmail({
            toEmail: accountHolder.email,
            userName: accountHolder.name,
            documentName,
            expectedHash,
            actualHash,
            riskScore: 75,
            detectedAt
        });
        return { attempted: true, ...result, recipient: accountHolder.email };
    } catch (error) {
        console.warn('[verificationController] Tamper alert email could not be dispatched:', error.message);
        return {
            attempted: true,
            sent: false,
            recipient: null,
            reason: 'Could not load the account holder for email notification.'
        };
    }
};

/**
 * Build the standard verification response body.
 * Never includes private-key material.
 */
const buildVerificationResponse = (verificationResult, sig, doc, extra = {}) => ({
    verified:   verificationResult.verified,
    status:     verificationResult.status,
    message:    verificationResult.verified
        ? 'Signature verified successfully. Document is authentic and unmodified.'
        : 'Signature verification failed. The document may have been tampered with.',
    verification: {
        documentId:           sig.documentId,
        signatureId:          sig._id,
        originalName:         doc.originalName,
        originalSha256:       verificationResult.originalSha256,
        currentSha256:        verificationResult.currentSha256,
        hashMatch:            verificationResult.hashMatch,
        cryptoSignatureValid: verificationResult.cryptoSignatureValid,
        signatureAlgorithm:   sig.signatureAlgorithm,
        hashAlgorithm:        sig.hashAlgorithm,
        rsaKeySize:           sig.rsaKeySize,
        signedAt:             sig.createdAt,
        verifiedAt:           new Date().toISOString(),
        ...extra
    }
});

// ─── Endpoint 1: POST /api/verification/stored/:documentId ───────────────────

/**
 * @desc    Verify the original stored PDF against its RSA-PSS signature.
 * @route   POST /api/verification/stored/:documentId
 * @access  Private (JWT cookie)
 */
export const verifyStoredDocument = async (req, res) => {
    const { documentId } = req.params;

    // Validate ObjectId format
    if (!mongoose.Types.ObjectId.isValid(documentId)) {
        return res.status(400).json({ message: 'Invalid document ID format.' });
    }

    // Locate document
    const document = await Document.findById(documentId);
    if (!document) {
        return res.status(404).json({ message: 'Document not found.' });
    }

    // Ownership check
    if (document.uploadedBy.toString() !== req.user._id.toString()) {
        return res.status(403).json({ message: 'You are not authorised to verify this document.' });
    }

    // Locate signature record
    const sig = await Signature.findOne({ documentId });
    if (!sig) {
        return res.status(400).json({ message: 'This document has not been signed yet. Sign it first.' });
    }

    // Ownership double-check on signature
    if (sig.signedBy.toString() !== req.user._id.toString()) {
        return res.status(403).json({ message: 'Signature ownership mismatch.' });
    }

    // Read stored PDF bytes
    const fileBuffer = readStoredFile(document.filePath);
    if (!fileBuffer) {
        return res.status(404).json({
            message: 'The original PDF file is no longer available on the server.'
        });
    }

    // Run verification (pure crypto — no private key involved)
    const result = verifyDocumentBuffer(
        fileBuffer,
        sig.signatureB64,
        sig.publicKeyPem,
        sig.sha256Hash
    );

    // Update verification tracking on the Signature record
    // (non-fatal if this fails — the verification result itself is still returned)
    try {
        await Signature.findByIdAndUpdate(sig._id, {
            lastVerifiedAt:         new Date(),
            lastVerificationStatus: result.status   // 'VALID' or 'TAMPERED'
        });
    } catch (dbErr) {
        console.warn('[verificationController] Could not update verification tracking:', dbErr.message);
    }

    // Phase 7: audit event for stored-document verification
    const auditAction = result.verified ? 'SIGNATURE_VERIFIED_STORED' : 'TAMPERING_DETECTED';
    const auditOutcome = result.verified ? 'SUCCESS' : 'TAMPERED';
    recordAuditEvent({
        userId:      req.user._id,
        documentId:  document._id,
        signatureId: sig._id,
        action:      auditAction,
        outcome:     auditOutcome,
        details:     result.verified
            ? `Stored document "${document.originalName}" verified as authentic and unmodified.`
            : `Stored document "${document.originalName}" FAILED verification — potential tampering detected.`,
        metadata: {
            originalName:       document.originalName,
            sha256Hash:         sig.sha256Hash,
            signatureAlgorithm: sig.signatureAlgorithm
        },
        req
    })
        .then(() => {
            if (result.status !== 'TAMPERED') return null;
            return evaluateUserRisk(req.user._id, {
                documentId: document._id,
                documentName: document.originalName,
                triggerAction: 'TAMPERING_DETECTED'
            });
        })
        .catch((err) => {
            console.error('[verificationController] Post-verification risk evaluation failed:', err.message);
        });

    return res.status(200).json(buildVerificationResponse(result, sig, document));
};

// ─── Endpoint 2: POST /api/verification/upload/:documentId ──────────────────

/**
 * @desc    Verify a candidate uploaded PDF against the stored RSA-PSS signature.
 *          The candidate file is read from req.file.buffer (multer memory storage)
 *          and immediately discarded — no temp files are written to disk.
 * @route   POST /api/verification/upload/:documentId
 * @access  Private (JWT cookie)
 */
export const verifyCandidatePdf = async (req, res) => {
    const { documentId } = req.params;

    // Validate ObjectId
    if (!mongoose.Types.ObjectId.isValid(documentId)) {
        return res.status(400).json({ message: 'Invalid document ID format.' });
    }

    // Candidate file must have been provided
    if (!req.file) {
        return res.status(400).json({ message: 'No candidate PDF file uploaded.' });
    }

    // Locate document
    const document = await Document.findById(documentId);
    if (!document) {
        return res.status(404).json({ message: 'Document not found.' });
    }

    // Ownership check
    if (document.uploadedBy.toString() !== req.user._id.toString()) {
        return res.status(403).json({ message: 'You are not authorised to verify this document.' });
    }

    // Locate signature record
    const sig = await Signature.findOne({ documentId });
    if (!sig) {
        return res.status(400).json({ message: 'This document has not been signed yet.' });
    }

    if (sig.signedBy.toString() !== req.user._id.toString()) {
        return res.status(403).json({ message: 'Signature ownership mismatch.' });
    }

    // Candidate PDF bytes come from multer memory storage (Buffer on req.file.buffer)
    // No temp file on disk — nothing to clean up.
    const candidateBuffer = req.file.buffer;

    // Run verification against stored signature and public key
    // IMPORTANT: The original stored PDF and Signature record are NEVER modified here.
    const result = verifyDocumentBuffer(
        candidateBuffer,
        sig.signatureB64,
        sig.publicKeyPem,
        sig.sha256Hash
    );
    const detectedAt = new Date();
    const emailNotificationPromise = result.status === 'TAMPERED'
        ? sendCandidateTamperEmail({
            userId: req.user._id,
            documentName: document.originalName,
            expectedHash: sig.sha256Hash,
            actualHash: result.currentSha256,
            detectedAt
        })
        : null;

    // Phase 7: audit event for candidate-PDF verification
    const auditActionC  = result.verified ? 'SIGNATURE_VERIFIED_CANDIDATE' : 'TAMPERING_DETECTED';
    const auditOutcomeC = result.verified ? 'SUCCESS' : 'TAMPERED';
    recordAuditEvent({
        userId:      req.user._id,
        documentId:  document._id,
        signatureId: sig._id,
        action:      auditActionC,
        outcome:     auditOutcomeC,
        details:     result.verified
            ? `Candidate PDF "${req.file.originalname}" matches the original signature for "${document.originalName}".`
            : `Candidate PDF "${req.file.originalname}" DOES NOT match the original signature for "${document.originalName}" — tampering detected.`,
        metadata: {
            originalName:      document.originalName,
            candidateFileName: req.file.originalname,
            sha256Hash:        sig.sha256Hash,
            signatureAlgorithm: sig.signatureAlgorithm
        },
        req
    })
        .then(() => {
            if (result.status !== 'TAMPERED') return null;
            return evaluateUserRisk(req.user._id, {
                documentId: document._id,
                documentName: document.originalName,
                triggerAction: 'TAMPERING_DETECTED',
                notificationResult: emailNotificationPromise
            });
        })
        .catch((err) => {
            console.error('[verificationController] Post-verification risk evaluation failed:', err.message);
        });

    const response = buildVerificationResponse(result, sig, document, {
        candidateFileName: req.file.originalname
    });
    if (emailNotificationPromise) {
        response.emailNotification = await emailNotificationPromise;
    }

    return res.status(200).json(response);
};
