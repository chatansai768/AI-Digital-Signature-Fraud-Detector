/**
 * auditRoutes.js — Phase 7: Audit Log & Signing History Routes
 *
 * All routes are protected by the JWT `protect` middleware.
 * Mounted at /api/audit in server.js.
 */

import express from 'express';
import { protect } from '../middleware/authMiddleware.js';
import {
    getSigningHistory,
    getAuditLogs,
    verifyChain
} from '../controllers/auditController.js';

const router = express.Router();

// All routes require authentication
router.use(protect);

// GET /api/audit/signing-history — list all signed documents for this user
router.get('/signing-history', getSigningHistory);

// GET /api/audit/logs — paginated audit log entries (filterable by action/outcome)
router.get('/logs', getAuditLogs);

// GET /api/audit/verify-chain — verify cryptographic hash chain integrity
router.get('/verify-chain', verifyChain);

export default router;
