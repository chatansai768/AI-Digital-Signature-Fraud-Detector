/**
 * verificationRoutes.js — Phase 6
 *
 * POST /api/verification/stored/:documentId
 *   Verify the stored PDF against its RSA-PSS signature.
 *
 * POST /api/verification/upload/:documentId
 *   Upload a candidate PDF and verify it against the stored signature.
 *   Uses multer MEMORY storage so the candidate file is never written to disk.
 */

import express  from 'express';
import multer   from 'multer';
import path     from 'path';

import { protect }             from '../middleware/authMiddleware.js';
import { verifyStoredDocument, verifyCandidatePdf } from '../controllers/verificationController.js';

const router = express.Router();

// ─── Multer: memory storage for candidate PDF uploads ───────────────────────
// Using memory storage means the file bytes live only in req.file.buffer
// and are garbage-collected after the request completes.
// No temp files are written to disk and no cleanup is needed.

const candidateFileFilter = (req, file, cb) => {
    const isPdf = file.mimetype === 'application/pdf'
        && path.extname(file.originalname).toLowerCase() === '.pdf';
    if (isPdf) {
        cb(null, true);
    } else {
        cb(new Error('Only PDF files are allowed for verification.'), false);
    }
};

const candidateUpload = multer({
    storage:    multer.memoryStorage(),
    fileFilter: candidateFileFilter,
    limits: {
        fileSize: 10 * 1024 * 1024    // same 10 MB limit as upload middleware
    }
});

// Error-handling wrapper so multer errors return JSON instead of HTML
const handleCandidateUpload = (req, res, next) => {
    const uploadSingle = candidateUpload.single('candidatePdf');
    uploadSingle(req, res, (err) => {
        if (err) {
            const status = err.message === 'File too large' ? 413 : 400;
            return res.status(status).json({ message: err.message });
        }
        next();
    });
};

// ─── Routes ──────────────────────────────────────────────────────────────────

// Verify the stored signed PDF on disk
router.post('/stored/:documentId', protect, verifyStoredDocument);

// Upload a candidate PDF and check it against the stored signature
router.post('/upload/:documentId', protect, handleCandidateUpload, verifyCandidatePdf);

export default router;
