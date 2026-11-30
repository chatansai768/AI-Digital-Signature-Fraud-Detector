import AuditLog from '../models/AuditLog.js';
import RiskAssessment from '../models/RiskAssessment.js';
import SecurityAlert from '../models/SecurityAlert.js';
import User from '../models/User.js';
import { sendTamperAlertEmail } from './notificationService.js';

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
const ML_TIMEOUT_MS = 3000;
const RISK_LEVELS = new Set(['LOW', 'MEDIUM', 'HIGH']);

const uniqueMetadataValues = (events, field) =>
    new Set(
        events
            .map((event) => event.metadata?.[field])
            .filter((value) => typeof value === 'string' && value.trim())
            .map((value) => value.trim())
    ).size;

export const extractUserBehavioralFeatures = async (userId) => {
    const now = new Date();
    const oneDayAgo = new Date(now.getTime() - DAY_MS);
    const oneHourAgo = new Date(now.getTime() - HOUR_MS);
    const events = await AuditLog.find({
        userId,
        createdAt: { $gte: oneDayAgo, $lte: now }
    })
        .select('action outcome metadata.ipAddress metadata.userAgent createdAt')
        .sort({ createdAt: 1 })
        .lean();

    const recentEvents = events.filter((event) => new Date(event.createdAt) >= oneHourAgo);
    const failedEvents = events.filter((event) =>
        ['FAILURE', 'TAMPERED'].includes(event.outcome)
    );
    const tamperEvents = events.filter(
        (event) => event.action === 'TAMPERING_DETECTED' || event.outcome === 'TAMPERED'
    );
    const offHoursEvents = events.filter((event) => {
        const hour = new Date(event.createdAt).getUTCHours();
        return hour < 6 || hour >= 22;
    });

    let minInterEventSeconds = 300;
    if (events.length > 1) {
        minInterEventSeconds = Infinity;
        for (let index = 1; index < events.length; index += 1) {
            const intervalSeconds =
                (new Date(events[index].createdAt) - new Date(events[index - 1].createdAt)) / 1000;
            minInterEventSeconds = Math.min(minInterEventSeconds, intervalSeconds);
        }
    }

    return {
        events_last_1h: recentEvents.length,
        signs_last_1h: recentEvents.filter((event) => event.action === 'DOCUMENT_SIGNED').length,
        tamper_count_24h: tamperEvents.length,
        failure_ratio_24h: events.length ? failedEvents.length / events.length : 0,
        off_hours_ratio: events.length ? offHoursEvents.length / events.length : 0,
        unique_ips_24h: uniqueMetadataValues(events, 'ipAddress'),
        unique_user_agents_24h: uniqueMetadataValues(events, 'userAgent'),
        min_inter_event_seconds: minInterEventSeconds
    };
};

const riskLevelFor = (riskScore) => {
    if (riskScore >= 70) return 'HIGH';
    if (riskScore >= 40) return 'MEDIUM';
    return 'LOW';
};

const scoreLocally = (features) => {
    const score =
        Math.min(features.tamper_count_24h * 35, 70) +
        Math.min(Math.max(0, features.events_last_1h - 20) * 1.5, 20) +
        Math.min(Math.max(0, features.signs_last_1h - 5) * 4, 25) +
        features.failure_ratio_24h * 40 +
        features.off_hours_ratio * 15 +
        Math.min(Math.max(0, features.unique_ips_24h - 2) * 5, 15) +
        Math.min(Math.max(0, features.unique_user_agents_24h - 3) * 3, 12) +
        (features.min_inter_event_seconds < 30
            ? ((30 - features.min_inter_event_seconds) / 30) * 15
            : 0);
    const riskScore = Math.min(100, Math.round(score));
    const reasons = [
        'The Python ML service was unavailable; risk was estimated using the local behavioral heuristic.'
    ];

    if (features.tamper_count_24h > 0) {
        reasons.push('Document-tampering events were recorded in the last 24 hours.');
    }
    if (features.events_last_1h > 20 || features.signs_last_1h > 5) {
        reasons.push('Signing or event activity is unusually high for a one-hour period.');
    }
    if (features.failure_ratio_24h > 0.25) {
        reasons.push('A high proportion of recent signing or verification events failed.');
    }
    if (features.off_hours_ratio > 0.5) {
        reasons.push('Most recorded activity occurred during off-hours.');
    }
    if (features.unique_ips_24h > 2 || features.unique_user_agents_24h > 3) {
        reasons.push('The session used an unusually large number of IP addresses or user agents.');
    }
    if (features.min_inter_event_seconds < 30) {
        reasons.push('Events occurred in an unusually tight burst.');
    }

    return {
        isAnomaly: riskScore >= 40,
        mlAnomalyScore: riskScore,
        riskScore,
        riskLevel: riskLevelFor(riskScore),
        reasons,
        engine: 'local_heuristic'
    };
};

const normalizeMlResponse = (result) => {
    if (
        !result ||
        typeof result.is_anomaly !== 'boolean' ||
        !RISK_LEVELS.has(result.risk_level) ||
        !Number.isFinite(result.risk_score) ||
        result.risk_score < 0 ||
        result.risk_score > 100 ||
        !Number.isFinite(result.ml_anomaly_score) ||
        result.ml_anomaly_score < 0 ||
        result.ml_anomaly_score > 100 ||
        !Array.isArray(result.reasons) ||
        !result.reasons.every((reason) => typeof reason === 'string')
    ) {
        throw new Error('ML service returned an invalid risk assessment');
    }

    return {
        isAnomaly: result.is_anomaly,
        mlAnomalyScore: result.ml_anomaly_score,
        riskScore: result.risk_score,
        riskLevel: result.risk_level,
        reasons: result.reasons,
        engine: 'isolation_forest'
    };
};

const sendHighRiskAlertEmail = async ({ userId, documentName, riskScore, detectedAt }) => {
    try {
        const user = await User.findById(userId).select('name email').lean();
        if (!user?.email) {
            const reason = 'The account holder does not have a notification email address.';
            console.warn(`[anomalyService] High-risk alert email was not sent: ${reason}`);
            return { attempted: true, sent: false, recipient: null, reason };
        }

        const result = await sendTamperAlertEmail({
            toEmail: user.email,
            userName: user.name,
            documentName,
            expectedHash: null,
            actualHash: null,
            riskScore,
            detectedAt
        });
        return { attempted: true, ...result, recipient: user.email };
    } catch (error) {
        const reason = 'Could not load the account holder for email notification.';
        console.warn(`[anomalyService] High-risk alert email was not sent: ${error.message}`);
        return { attempted: true, sent: false, recipient: null, reason };
    }
};

const updateAlertEmailStatus = (alertId, notificationPromise) => {
    Promise.resolve(notificationPromise)
        .then((result) =>
            SecurityAlert.findByIdAndUpdate(alertId, {
                $set: {
                    emailNotified: result?.sent === true,
                    emailRecipient: result?.recipient || null,
                    emailReason: result?.reason || null
                }
            })
        )
        .catch((error) => {
            console.warn('[anomalyService] Could not update alert email status:', error.message);
        });
};

const assessWithMlService = async (features) => {
    const baseUrl = process.env.ML_SERVICE_URL || 'http://127.0.0.1:8000';
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), ML_TIMEOUT_MS);

    try {
        const response = await fetch(`${baseUrl.replace(/\/$/, '')}/analyze`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(features),
            signal: controller.signal
        });
        if (!response.ok) {
            throw new Error(`ML service responded with HTTP ${response.status}`);
        }
        return normalizeMlResponse(await response.json());
    } finally {
        clearTimeout(timeout);
    }
};

export const evaluateUserRisk = async (userId, options = {}) => {
    const {
        documentId = null,
        documentName = 'Recent account activity',
        triggerAction = 'MANUAL_EVALUATION',
        notificationResult = null
    } = options;
    const features = await extractUserBehavioralFeatures(userId);

    let assessment;
    try {
        assessment = await assessWithMlService(features);
    } catch (error) {
        console.warn(
            '[anomalyService] ML service unavailable; using local heuristic:',
            error.message
        );
        assessment = scoreLocally(features);
    }

    if (triggerAction === 'TAMPERING_DETECTED') {
        const tamperingReason = 'A document tampering event triggered this assessment.';
        assessment = {
            ...assessment,
            isAnomaly: true,
            riskScore: Math.max(75, assessment.riskScore),
            riskLevel: 'HIGH',
            reasons: assessment.reasons.includes(tamperingReason)
                ? assessment.reasons
                : [...assessment.reasons, tamperingReason]
        };
    }

    const savedAssessment = await RiskAssessment.create({
        userId,
        riskScore: assessment.riskScore,
        riskLevel: assessment.riskLevel,
        isAnomaly: assessment.isAnomaly,
        mlAnomalyScore: assessment.mlAnomalyScore,
        features,
        reasons: assessment.reasons,
        engine: assessment.engine
    });

    if (assessment.riskLevel === 'MEDIUM' || assessment.riskLevel === 'HIGH') {
        const alert = await SecurityAlert.create({
            userId,
            documentId,
            documentName,
            severity: assessment.riskLevel,
            riskScore: assessment.riskScore,
            title: assessment.riskLevel === 'HIGH'
                ? 'High-risk signing activity detected'
                : 'Unusual signing activity detected',
            reasons: assessment.reasons,
            triggerAction,
            emailNotified: assessment.riskLevel === 'HIGH' ? null : false
        });

        if (assessment.riskLevel === 'HIGH') {
            const emailPromise = notificationResult
                ? Promise.resolve(notificationResult)
                : sendHighRiskAlertEmail({
                    userId,
                    documentName,
                    riskScore: assessment.riskScore,
                    detectedAt: alert.createdAt
                });
            updateAlertEmailStatus(alert._id, emailPromise);
        }
    }

    return savedAssessment;
};
