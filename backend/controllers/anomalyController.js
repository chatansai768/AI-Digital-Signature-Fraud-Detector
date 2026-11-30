import mongoose from 'mongoose';
import RiskAssessment from '../models/RiskAssessment.js';
import SecurityAlert from '../models/SecurityAlert.js';
import { evaluateUserRisk } from '../services/anomalyService.js';

export const getAnomalyStatus = async (req, res, next) => {
    try {
        const [latestAssessment, openAlerts] = await Promise.all([
            RiskAssessment.findOne({ userId: req.user._id })
                .sort({ createdAt: -1 })
                .lean(),
            SecurityAlert.countDocuments({ userId: req.user._id, status: 'OPEN' })
        ]);

        return res.json({ status: 'ready', latestAssessment, openAlerts });
    } catch (error) {
        return next(error);
    }
};

export const evaluateAnomalyRisk = async (req, res, next) => {
    try {
        const assessment = await evaluateUserRisk(req.user._id, {
            triggerAction: 'MANUAL_EVALUATION'
        });
        return res.status(200).json({ assessment });
    } catch (error) {
        return next(error);
    }
};

export const getSecurityAlerts = async (req, res, next) => {
    try {
        const alerts = await SecurityAlert.find({ userId: req.user._id })
            .sort({ createdAt: -1 })
            .limit(100)
            .lean();
        return res.json({ alerts });
    } catch (error) {
        return next(error);
    }
};

export const acknowledgeSecurityAlert = async (req, res, next) => {
    try {
        const { alertId } = req.params;
        if (!mongoose.Types.ObjectId.isValid(alertId)) {
            return res.status(400).json({ message: 'Invalid alert ID.' });
        }

        const alert = await SecurityAlert.findOneAndUpdate(
            { _id: alertId, userId: req.user._id, status: 'OPEN' },
            { $set: { status: 'ACKNOWLEDGED', acknowledgedAt: new Date() } },
            { new: true, runValidators: true }
        );
        if (alert) return res.json({ alert });

        const existingAlert = await SecurityAlert.findOne({
            _id: alertId,
            userId: req.user._id
        }).select('status');
        if (!existingAlert) {
            return res.status(404).json({ message: 'Security alert not found.' });
        }
        return res.status(409).json({ message: 'Security alert has already been acknowledged.' });
    } catch (error) {
        return next(error);
    }
};
