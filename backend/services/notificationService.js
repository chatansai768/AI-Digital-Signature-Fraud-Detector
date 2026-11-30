import nodemailer from 'nodemailer';

const escapeHtml = (value) =>
    String(value ?? '')
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&#39;');

const reportFailure = (reason) => {
    console.warn(`[notificationService] Tamper alert email was not sent: ${reason}`);
    return { sent: false, reason };
};

let smtpTransporter;

const getSmtpTransporter = (port) => {
    if (!smtpTransporter) {
        smtpTransporter = nodemailer.createTransport({
            host: process.env.SMTP_HOST || 'smtp.gmail.com',
            port,
            secure: port === 465,
            pool: true,
            maxConnections: 1,
            auth: {
                user: process.env.SMTP_USER,
                pass: process.env.SMTP_PASS
            },
            connectionTimeout: 5000,
            greetingTimeout: 5000,
            socketTimeout: 8000
        });
    }
    return smtpTransporter;
};

export const sendTamperAlertEmail = async (options = {}) => {
    const {
        toEmail,
        userName,
        documentName,
        expectedHash,
        actualHash,
        riskScore,
        detectedAt
    } = options;

    if (!process.env.SMTP_USER || !process.env.SMTP_PASS) {
        return reportFailure('SMTP_USER or SMTP_PASS is not configured.');
    }
    if (!toEmail) {
        return reportFailure('The account does not have a notification email address.');
    }

    const port = Number(process.env.SMTP_PORT || 587);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return reportFailure('SMTP_PORT must be a valid TCP port.');
    }

    const detectedDate = new Date(detectedAt || Date.now());
    const formattedDetectedAt = Number.isNaN(detectedDate.getTime())
        ? new Date().toISOString()
        : detectedDate.toISOString();
    const safeScore = Number.isFinite(Number(riskScore))
        ? `${Math.max(0, Math.min(100, Number(riskScore)))}/100`
        : 'Unavailable';
    const expectedHashText = expectedHash ? escapeHtml(expectedHash) : '';
    const actualHashText = actualHash ? escapeHtml(actualHash) : '';
    const hasHashComparison = Boolean(expectedHashText && actualHashText);
    const hashSummary = hasHashComparison
        ? `<p><strong>Expected SHA-256:</strong><br><code>${expectedHashText}</code></p>
           <p><strong>Observed SHA-256:</strong><br><code>${actualHashText}</code></p>`
        : '<p>No direct SHA-256 comparison was available for this behavioral risk alert.</p>';
    const greeting = escapeHtml(userName || 'Account holder');
    const safeDocumentName = escapeHtml(documentName || 'Recent account activity');

    try {
        const info = await getSmtpTransporter(port).sendMail({
            from: {
                name: process.env.ALERT_FROM_NAME || 'AI Digital Signature Fraud Detector',
                address: process.env.SMTP_USER
            },
            to: toEmail,
            subject: 'Security alert: unusual signing activity detected',
            text: [
                `Hello ${userName || 'Account holder'},`,
                '',
                `A security alert was detected for: ${documentName || 'Recent account activity'}.`,
                hasHashComparison
                    ? `Expected SHA-256: ${expectedHash}`
                    : 'No direct SHA-256 comparison was available for this behavioral risk alert.',
                hasHashComparison ? `Observed SHA-256: ${actualHash}` : '',
                `Risk score: ${safeScore}`,
                `Detected at: ${formattedDetectedAt}`,
                '',
                'If this activity was unexpected, review your account security and signing history.'
            ].filter(Boolean).join('\n'),
            html: `
                <div style="font-family:Arial,sans-serif;max-width:640px;margin:auto;color:#1f2937">
                    <div style="background:#991b1b;color:#fff;padding:18px 22px;border-radius:8px 8px 0 0">
                        <h1 style="font-size:20px;margin:0">Security alert</h1>
                    </div>
                    <div style="border:1px solid #e5e7eb;border-top:0;padding:22px;border-radius:0 0 8px 8px">
                        <p>Hello ${greeting},</p>
                        <p>Unusual activity was detected for <strong>${safeDocumentName}</strong>.</p>
                        <div style="background:#fef2f2;border-left:4px solid #dc2626;padding:12px 14px">
                            <strong>Risk score: ${safeScore}</strong>
                            ${hashSummary}
                        </div>
                        <p><strong>Detected at:</strong> ${escapeHtml(formattedDetectedAt)}</p>
                        <p>If this activity was unexpected, review your account security and signing history.</p>
                        <p style="font-size:12px;color:#6b7280">This alert is informational and does not by itself prove fraud.</p>
                    </div>
                </div>`
        });

        return { sent: true, reason: 'SMTP accepted the alert message.', messageId: info.messageId };
    } catch (error) {
        const reason = error?.code === 'ETIMEDOUT' || error?.code === 'ESOCKET'
            ? 'The SMTP connection timed out.'
            : `SMTP delivery failed${error?.message ? `: ${error.message}` : '.'}`;
        return reportFailure(reason);
    }
};
