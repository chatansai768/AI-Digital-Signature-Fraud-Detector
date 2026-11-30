import mongoose from 'mongoose';

const riskAssessmentSchema = new mongoose.Schema(
    {
        userId: {
            type: mongoose.Schema.Types.ObjectId,
            ref: 'User',
            required: true,
            index: true
        },
        riskScore: {
            type: Number,
            min: 0,
            max: 100,
            required: true
        },
        riskLevel: {
            type: String,
            enum: ['LOW', 'MEDIUM', 'HIGH'],
            required: true
        },
        isAnomaly: {
            type: Boolean,
            required: true
        },
        mlAnomalyScore: {
            type: Number,
            min: 0,
            max: 100,
            required: true
        },
        features: {
            type: mongoose.Schema.Types.Mixed,
            required: true
        },
        reasons: {
            type: [String],
            default: []
        },
        engine: {
            type: String,
            enum: ['isolation_forest', 'local_heuristic'],
            required: true
        },
        createdAt: {
            type: Date,
            default: Date.now,
            immutable: true
        }
    },
    { timestamps: false }
);

riskAssessmentSchema.index({ userId: 1, createdAt: -1 });

const RiskAssessment = mongoose.model('RiskAssessment', riskAssessmentSchema);

export default RiskAssessment;
