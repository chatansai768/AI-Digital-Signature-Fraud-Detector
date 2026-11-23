import express from 'express';
import { protect }     from '../middleware/authMiddleware.js';
import { signDocument, getSignature } from '../controllers/signingController.js';

const router = express.Router();

// POST /api/signing/:documentId  — create RSA-PSS signature for a document
router.post('/:documentId', protect, signDocument);

// GET  /api/signing/:documentId  — retrieve existing signature record
router.get('/:documentId',  protect, getSignature);

export default router;

