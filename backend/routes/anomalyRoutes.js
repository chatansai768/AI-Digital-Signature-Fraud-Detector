import express from 'express';
import { protect } from '../middleware/authMiddleware.js';
import {
    acknowledgeSecurityAlert,
    evaluateAnomalyRisk,
    getAnomalyStatus,
    getSecurityAlerts
} from '../controllers/anomalyController.js';

const router = express.Router();

router.use(protect);
router.get('/status', getAnomalyStatus);
router.post('/evaluate', evaluateAnomalyRisk);
router.get('/alerts', getSecurityAlerts);
router.patch('/alerts/:alertId/acknowledge', acknowledgeSecurityAlert);

export default router;
