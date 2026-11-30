import assert from 'node:assert/strict';
import AuditLog from './models/AuditLog.js';
import RiskAssessment from './models/RiskAssessment.js';
import SecurityAlert from './models/SecurityAlert.js';
import {
    evaluateUserRisk,
    extractUserBehavioralFeatures
} from './services/anomalyService.js';

const now = Date.now();
const events = [
    {
        action: 'USER_LOGIN',
        outcome: 'SUCCESS',
        metadata: { ipAddress: '192.0.2.1', userAgent: 'Browser A' },
        createdAt: new Date(now - 23 * 60 * 60 * 1000)
    },
    {
        action: 'DOCUMENT_SIGNED',
        outcome: 'SUCCESS',
        metadata: { ipAddress: '192.0.2.2', userAgent: 'Browser B' },
        createdAt: new Date(now - 10 * 60 * 1000)
    },
    {
        action: 'TAMPERING_DETECTED',
        outcome: 'TAMPERED',
        metadata: { ipAddress: '192.0.2.2', userAgent: 'Browser B' },
        createdAt: new Date(now - 5 * 60 * 1000)
    }
];

const originalFind = AuditLog.find;
const originalAssessmentCreate = RiskAssessment.create;
const originalAlertCreate = SecurityAlert.create;
const originalAlertUpdate = SecurityAlert.findByIdAndUpdate;
const originalFetch = globalThis.fetch;
let createdAssessment;
let createdAlert;
let alertCount = 0;

AuditLog.find = () => ({
    select() { return this; },
    sort() { return this; },
    lean: async () => events
});
RiskAssessment.create = async (data) => {
    createdAssessment = data;
    return { ...data, _id: 'assessment-test-id' };
};
SecurityAlert.create = async (data) => {
    createdAlert = data;
    alertCount += 1;
    return { ...data, _id: 'alert-test-id' };
};
SecurityAlert.findByIdAndUpdate = async (id, update) => {
    Object.assign(createdAlert, update.$set);
    return createdAlert;
};
globalThis.fetch = async () => ({ ok: false, status: 503 });

try {
    const features = await extractUserBehavioralFeatures('test-user-id');
    assert.equal(features.events_last_1h, 2);
    assert.equal(features.signs_last_1h, 1);
    assert.equal(features.tamper_count_24h, 1);
    assert.equal(features.failure_ratio_24h, 1 / 3);
    assert.equal(features.unique_ips_24h, 2);
    assert.equal(features.unique_user_agents_24h, 2);
    assert.equal(features.min_inter_event_seconds, 300);
    assert.equal(features.off_hours_ratio, events.filter(({ createdAt }) => {
        const hour = createdAt.getUTCHours();
        return hour < 6 || hour >= 22;
    }).length / events.length);

    const assessment = await evaluateUserRisk('test-user-id', {
        documentId: 'test-document-id',
        triggerAction: 'TAMPERING_DETECTED',
        notificationResult: Promise.resolve({
            sent: true,
            recipient: 'account-holder@example.test',
            reason: 'SMTP accepted the alert message.'
        })
    });
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(assessment.engine, 'local_heuristic');
    assert.equal(assessment.riskLevel, 'HIGH');
    assert.equal(assessment.isAnomaly, true);
    assert.equal(createdAssessment.features.tamper_count_24h, 1);
    assert.equal(createdAlert.severity, 'HIGH');
    assert.equal(createdAlert.triggerAction, 'TAMPERING_DETECTED');
    assert.equal(createdAlert.emailNotified, true);
    assert.equal(createdAlert.emailRecipient, 'account-holder@example.test');
    assert.equal(createdAlert.emailReason, 'SMTP accepted the alert message.');

    globalThis.fetch = async (url, request) => {
        assert.ok(url.endsWith('/analyze'));
        assert.equal(JSON.parse(request.body).tamper_count_24h, 1);
        return {
            ok: true,
            json: async () => ({
                is_anomaly: false,
                ml_anomaly_score: 0,
                risk_score: 0,
                risk_level: 'LOW',
                reasons: ['No significant deviations were detected.']
            })
        };
    };
    const mlAssessment = await evaluateUserRisk('test-user-id');
    assert.equal(mlAssessment.engine, 'isolation_forest');
    assert.equal(mlAssessment.riskLevel, 'LOW');
    assert.equal(alertCount, 1);

    console.log('Phase 8 feature extraction, ML integration, and offline alert tests passed.');
} finally {
    AuditLog.find = originalFind;
    RiskAssessment.create = originalAssessmentCreate;
    SecurityAlert.create = originalAlertCreate;
    SecurityAlert.findByIdAndUpdate = originalAlertUpdate;
    globalThis.fetch = originalFetch;
}
