/**
 * signingController.js — Phase 5: RSA digital-signature creation
 *
 * Endpoints handled:
 *   POST /api/signing/:documentId   → sign an uploaded PDF
 *   GET  /api/signing/:documentId   → get signing record for a document
 *
 * Security checklist:
 *   ✓ All routes protected by existing JWT `protect` middleware.
 *   ✓ Document ownership verified before signing.
 *   ✓ Private key never returned in any response.
 *   ✓ Private key never written to console logs.
 *   ✓ Signing uses actual file bytes (not filename/metadata).
 *   ✓ Per-user key pair generated once and reused.
 *   ✓ Private key encrypted at rest with AES-256-GCM.
 */

import fs          from 'fs';
import path        from 'path';
import crypto      from 'crypto';

import Document    from '../models/Document.js';
import Signature   from '../models/Signature.js';
import UserKey     from '../models/UserKey.js';
import {
    generateRsaKeyPair,
    signDocumentBuffer,
    verifySelfTest,
    SIGNING_METADATA
} from '../services/rsaKeyService.js';
import { recordAuditEvent } from '../services/auditService.js';
import { evaluateUserRisk } from '../services/anomalyService.js';

// ─── Helper ──────────────────────────────────────────────────────────────────

/**
 * Read the PDF bytes from disk and compute their SHA-256 hex digest.
 * Returns both so the controller can compare with the stored Phase-4 hash.
 */
const readFileAndHash = (filePath) =>
    new Promise((resolve, reject) => {
        const hash   = crypto.createHash('sha256');
        const chunks = [];

        const stream = fs.createReadStream(filePath);
        stream.on('error', reject);
        stream.on('data', (chunk) => { hash.update(chunk); chunks.push(chunk); });
        stream.on('end',  () => resolve({
            fileBuffer: Buffer.concat(chunks),
            sha256Hex:  hash.digest('hex')
        }));
    });

/**
 * Retrieve or lazily generate the RSA key pair for a user.
 * Key generation happens only once; subsequent calls reuse the stored pair.
 *
 * @param {string} userId
 * @returns {Promise<{ publicKeyPem: string, encryptedPrivateKey: string }>}
 */
const getOrCreateUserKey = async (userId) => {
    // `select('+encryptedPrivateKey')` overrides the schema's select:false
    let userKey = await UserKey.findOne({ userId }).select('+encryptedPrivateKey');

    let isNewKey = false;

    if (!userKey) {
        // First time signing for this user — generate a fresh key pair
        const { publicKeyPem, encryptedPrivateKey } = generateRsaKeyPair();

        userKey = await UserKey.create({
            userId,
            publicKeyPem,
            encryptedPrivateKey,
            rsaKeySize: SIGNING_METADATA.rsaKeySize
        });

        // Re-fetch with encryptedPrivateKey included
        userKey = await UserKey.findOne({ userId }).select('+encryptedPrivateKey');
        isNewKey = true;
    }

    return { userKey, isNewKey };
};

// ─── POST /api/signing/:documentId ───────────────────────────────────────────

/**
 * @desc    Create an RSA-PSS digital signature for an uploaded PDF
 * @route   POST /api/signing/:documentId
 * @access  Private (JWT cookie)
 */
export const signDocument = async (req, res) => {
    const { documentId } = req.params;
    const userId         = req.user._id;

    // ── 1. Validate & locate the document ────────────────────────────────────
    let document;
    try {
        document = await Document.findById(documentId);
    } catch {
        return res.status(400).json({ message: 'Invalid document ID.' });
    }

    if (!document) {
        return res.status(404).json({ message: 'Document not found.' });
    }

    // ── 2. Authorisation: document must belong to the requesting user ─────────
    if (document.uploadedBy.toString() !== userId.toString()) {
        return res.status(403).json({ message: 'You are not authorised to sign this document.' });
    }

    // ── 3. Guard: has this document already been signed? ──────────────────────
    const existingSignature = await Signature.findOne({ documentId });
    if (existingSignature) {
        // Return the existing record rather than signing again
        return res.status(200).json({
            message: 'This document was already signed. Returning existing signature record.',
            alreadySigned: true,
            signature: buildSignatureResponse(existingSignature, document)
        });
    }

    // ── 4. Read actual PDF bytes and compute SHA-256 ──────────────────────────
    if (!document.filePath || !fs.existsSync(document.filePath)) {
        return res.status(404).json({
            message: 'The original PDF file is no longer available on the server.'
        });
    }

    let fileBuffer, sha256Hex;
    try {
        ({ fileBuffer, sha256Hex } = await readFileAndHash(document.filePath));
    } catch (err) {
        console.error('[signingController] File read error:', err.message);
        return res.status(500).json({ message: 'Failed to read the document file.' });
    }

    // Compare computed hash with the Phase-4 stored hash as a consistency check
    if (document.sha256Hash && document.sha256Hash !== sha256Hex) {
        return res.status(409).json({
            message:
                'Document integrity check failed: the stored SHA-256 hash does not match ' +
                'the current file. The file may have been modified after upload.'
        });
    }

    // ── 5. Get or create the user's RSA key pair ──────────────────────────────
    let userKey;
    let isNewKey = false;
    try {
        ({ userKey, isNewKey } = await getOrCreateUserKey(userId));
    } catch (err) {
        console.error('[signingController] Key management error:', err.message);
        // Sanitise: do not reveal key-service internals to the client
        return res.status(500).json({
            message:
                err.message.includes('KEY_ENCRYPTION_SECRET')
                    ? 'Server signing configuration error. Contact the administrator.'
                    : 'Failed to retrieve or generate signing keys.'
        });
    }

    // ── 6. Create the RSA-PSS signature ───────────────────────────────────────
    let signatureB64;
    try {
        signatureB64 = signDocumentBuffer(fileBuffer, userKey.encryptedPrivateKey);
    } catch (err) {
        console.error('[signingController] Signing error:', err.message);
        return res.status(500).json({ message: 'Failed to create digital signature.' });
    }

    // ── 7. Internal self-test (automated verification — NOT Phase 6 UI) ───────
    try {
        const isValid = verifySelfTest(fileBuffer, signatureB64, userKey.publicKeyPem);
        if (!isValid) {
            console.error('[signingController] Self-test FAILED — signature does not verify.');
            return res.status(500).json({ message: 'Signature self-verification failed. Signing aborted.' });
        }
    } catch (err) {
        console.error('[signingController] Self-test error:', err.message);
        return res.status(500).json({ message: 'Signature self-verification error. Signing aborted.' });
    }

    // ── 8. Persist signature record ───────────────────────────────────────────
    let signatureRecord;
    try {
        signatureRecord = await Signature.create({
            documentId:          document._id,
            signedBy:            userId,
            sha256Hash:          sha256Hex,
            signatureB64,
            publicKeyPem:        userKey.publicKeyPem,
            signatureAlgorithm:  SIGNING_METADATA.signatureAlgorithm,
            hashAlgorithm:       SIGNING_METADATA.hashAlgorithm,
            paddingScheme:       SIGNING_METADATA.paddingScheme,
            rsaKeySize:          SIGNING_METADATA.rsaKeySize,
            status:              'SIGNED'
        });
    } catch (err) {
        console.error('[signingController] DB save error:', err.message);
        return res.status(500).json({ message: 'Failed to save signature record.' });
    }

    // ── 9. Update the Document status ─────────────────────────────────────────
    try {
        await Document.findByIdAndUpdate(document._id, {
            status:      'SIGNED',
            sha256Hash:  sha256Hex   // ensure hash is up-to-date
        });
    } catch (err) {
        // Non-fatal: signature is saved; the Document status update is cosmetic
        console.warn('[signingController] Could not update Document status:', err.message);
    }

    // ── 10. Phase 7 audit events ──────────────────────────────────────────────
    // Log RSA_KEY_GENERATED only when a fresh key pair was just created.
    if (isNewKey) {
        recordAuditEvent({
            userId,
            action:  'RSA_KEY_GENERATED',
            outcome: 'SUCCESS',
            details: `Generated a new 2048-bit RSA key pair for user ${userId}.`,
            metadata: { signatureAlgorithm: 'RSA-PSS' },
            req
        }).catch(() => {});
    }

    // Always log the signing event for a newly signed document.
    recordAuditEvent({
        userId,
        documentId:  document._id,
        signatureId: signatureRecord._id,
        action:      'DOCUMENT_SIGNED',
        outcome:     'SUCCESS',
        details:     `Signed "${document.originalName}" using 2048-bit RSA-PSS with SHA-256.`,
        metadata: {
            originalName:       document.originalName,
            sha256Hash:         sha256Hex,
            signatureAlgorithm: 'RSA-PSS'
        },
        req
    })
        .then(() => evaluateUserRisk(userId, {
            documentId: document._id,
            documentName: document.originalName,
            triggerAction: 'DOCUMENT_SIGNED'
        }))
        .catch((err) => {
            console.error('[signingController] Post-signing risk evaluation failed:', err.message);
        });

    // ── 11. Return success response (no private key!) ─────────────────────────
    return res.status(201).json({
        message:       'Digital signature created successfully. Your document has been signed using RSA-PSS with SHA-256.',
        alreadySigned: false,
        signature:     buildSignatureResponse(signatureRecord, document)
    });
};

// ─── GET /api/signing/:documentId ────────────────────────────────────────────

/**
 * @desc    Get the signature record for a specific document
 * @route   GET /api/signing/:documentId
 * @access  Private (JWT cookie)
 */
export const getSignature = async (req, res) => {
    const { documentId } = req.params;
    const userId         = req.user._id;

    let document;
    try {
        document = await Document.findById(documentId);
    } catch {
        return res.status(400).json({ message: 'Invalid document ID.' });
    }

    if (!document) {
        return res.status(404).json({ message: 'Document not found.' });
    }

    if (document.uploadedBy.toString() !== userId.toString()) {
        return res.status(403).json({ message: 'Not authorised.' });
    }

    const signatureRecord = await Signature.findOne({ documentId });
    if (!signatureRecord) {
        return res.status(404).json({ message: 'No signature found for this document.' });
    }

    return res.json({ signature: buildSignatureResponse(signatureRecord, document) });
};

// ─── Shared response shaper ───────────────────────────────────────────────────

/**
 * Build a safe API response object for a signature record.
 * NEVER includes private-key material or encrypted key envelopes.
 */
const buildSignatureResponse = (sig, doc) => ({
    signatureId:        sig._id,
    documentId:         sig.documentId,
    originalName:       doc.originalName,
    sha256Hash:         sig.sha256Hash,
    signatureB64:       sig.signatureB64,   // the actual RSA-PSS signature
    signatureAlgorithm: sig.signatureAlgorithm,
    hashAlgorithm:      sig.hashAlgorithm,
    paddingScheme:      sig.paddingScheme,
    rsaKeySize:         sig.rsaKeySize,
    status:             sig.status,
    signedAt:           sig.createdAt
    // publicKeyPem intentionally omitted from normal list; available via Phase 6 endpoint
});

