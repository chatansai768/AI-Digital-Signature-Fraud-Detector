import mongoose from 'mongoose';

const securityAlertSchema = new mongoose.Schema(
    {
        userId: {
            type: mongoose.Schema.Types.ObjectId,
            ref: 'User',
            required: true,
            index: true
        },
        documentId: {
            type: mongoose.Schema.Types.ObjectId,
            ref: 'Document',
            default: null,
            index: true
        },
        documentName: {
            type: String,
            default: 'Recent account activity'
        },
        severity: {
            type: String,
            enum: ['MEDIUM', 'HIGH'],
            required: true
        },
        riskScore: {
            type: Number,
            min: 0,
            max: 100,
            required: true
        },
        title: {
            type: String,
            required: true,
            trim: true
        },
        reasons: {
            type: [String],
            default: []
        },
        triggerAction: {
            type: String,
            required: true
        },
        status: {
            type: String,
            enum: ['OPEN', 'ACKNOWLEDGED'],
            default: 'OPEN',
            index: true
        },
        acknowledgedAt: {
            type: Date,
            default: null
        },
        emailNotified: {
            type: Boolean,
            default: null
        },
        emailRecipient: {
            type: String,
            default: null,
            trim: true
        },
        emailReason: {
            type: String,
            default: null,
            trim: true
        },
        createdAt: {
            type: Date,
            default: Date.now,
            immutable: true
        }
    },
    { timestamps: false }
);

securityAlertSchema.index({ userId: 1, status: 1, createdAt: -1 });

const SecurityAlert = mongoose.model('SecurityAlert', securityAlertSchema);

export default SecurityAlert;
