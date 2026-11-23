/**
 * UserKey.js — Mongoose model for per-user RSA key pairs (Phase 5)
 *
 * ONE document per user.  Uses a unique index on userId to enforce this.
 *
 * Fields:
 *   userId             → reference to the User record
 *   publicKeyPem       → PEM / SPKI public key (safe to store in plain text)
 *   encryptedPrivateKey → AES-256-GCM envelope (IV + authTag + ciphertext)
 *                         produced by rsaKeyService.encryptPrivateKey()
 *
 * SECURITY:
 *   encryptedPrivateKey is NEVER returned in any API response.
 *   The decryption key (KEY_ENCRYPTION_SECRET) lives only in .env.
 */

import mongoose from 'mongoose';

const userKeySchema = new mongoose.Schema(
    {
        userId: {
            type:     mongoose.Schema.Types.ObjectId,
            ref:      'User',
            required: true,
            unique:   true,   // exactly one key pair per user
            index:    true
        },

        // PEM-encoded RSA public key (SPKI format, safe to store in plain)
        publicKeyPem: {
            type:     String,
            required: true
        },

        // AES-256-GCM envelope: base64( IV[12] | authTag[16] | ciphertext )
        // Decrypted in-memory by rsaKeyService.decryptPrivateKey() only when
        // needed for signing — never returned to the frontend.
        encryptedPrivateKey: {
            type:     String,
            required: true,
            select:   false   // excluded from normal queries by default
        },

        rsaKeySize: {
            type:    Number,
            default: 2048
        }
    },
    {
        timestamps: true
    }
);

const UserKey = mongoose.model('UserKey', userKeySchema);
export default UserKey;

