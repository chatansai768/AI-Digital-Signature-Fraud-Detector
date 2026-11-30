/**
 * testPhase6.mjs — Automated Phase 6 Cryptographic Self-Tests
 *
 * Tests:
 *   1. VALID verification: unmodified PDF + correct signature + correct key
 *   2. TAMPERED: 1-byte modification → verified:false, hashMatch:false, cryptoSignatureValid:false
 *   3. Wrong public key → cryptoSignatureValid:false
 *   4. Corrupted/malformed Base64 signature → clean false (no crash)
 *   5. verifyDocumentBuffer returns correct status strings
 *   6. Output shape validation (all required fields present)
 */

import crypto  from 'crypto';
import process from 'process';

// Bootstrap fake KEY_ENCRYPTION_SECRET for the service
process.env.KEY_ENCRYPTION_SECRET = crypto.randomBytes(32).toString('hex');

import {
    generateRsaKeyPair,
    signDocumentBuffer,
    verifyDocumentBuffer,
    SIGNING_METADATA
} from './services/rsaKeyService.js';

let pass = 0;
let fail = 0;

const ok    = (label) => { console.log(`  ✓  ${label}`); pass++; };
const fail_ = (label, e) => { console.error(`  ✗  ${label}: ${e?.message ?? e}`); fail++; };

const assert = (cond, label) => {
    if (!cond) throw new Error(`Assertion failed: ${label}`);
};

console.log('\n═══ Phase 6 Verification Self-Tests ═════════════════════\n');

try {
    // ── Setup: generate a key pair and sign a sample PDF buffer ──────────────
    const { publicKeyPem, encryptedPrivateKey } = generateRsaKeyPair();
    const originalBytes  = Buffer.from('This is the original PDF content. Version 1.0.');
    const signatureB64   = signDocumentBuffer(originalBytes, encryptedPrivateKey);
    const originalSha256 = crypto.createHash('sha256').update(originalBytes).digest('hex');

    // ── Test 1: VALID — unmodified PDF ───────────────────────────────────────
    console.log('Test 1: Valid verification (unmodified PDF)');
    try {
        const r = verifyDocumentBuffer(originalBytes, signatureB64, publicKeyPem, originalSha256);
        assert(r.verified              === true,    'verified');
        assert(r.status                === 'VALID', 'status');
        assert(r.hashMatch             === true,    'hashMatch');
        assert(r.cryptoSignatureValid  === true,    'cryptoSignatureValid');
        assert(r.originalSha256        === originalSha256, 'originalSha256');
        assert(r.currentSha256         === originalSha256, 'currentSha256 matches');
        ok('verified=true, status=VALID, hashMatch=true, cryptoSignatureValid=true');
    } catch (e) { fail_('Test 1', e); }

    // ── Test 2: TAMPERED — single byte modified ───────────────────────────────
    console.log('\nTest 2: 1-byte tampered PDF');
    try {
        const tamperedBytes = Buffer.from(originalBytes);
        tamperedBytes[0] = tamperedBytes[0] ^ 0xFF;   // flip all bits of first byte

        const r = verifyDocumentBuffer(tamperedBytes, signatureB64, publicKeyPem, originalSha256);
        assert(r.verified              === false,      'verified must be false');
        assert(r.status                === 'TAMPERED', 'status must be TAMPERED');
        assert(r.hashMatch             === false,      'hashMatch must be false');
        assert(r.cryptoSignatureValid  === false,      'cryptoSignatureValid must be false');
        assert(r.currentSha256         !== originalSha256, 'currentSha256 must differ');
        ok('1-byte modification detected: verified=false, status=TAMPERED, hashMatch=false, cryptoSignatureValid=false');
    } catch (e) { fail_('Test 2', e); }

    // ── Test 3: Wrong public key ──────────────────────────────────────────────
    console.log('\nTest 3: Wrong public key');
    try {
        const { publicKeyPem: wrongKey } = generateRsaKeyPair();
        const r = verifyDocumentBuffer(originalBytes, signatureB64, wrongKey, originalSha256);
        // Hash will match (same bytes), but RSA-PSS will fail
        assert(r.hashMatch            === true,      'hashMatch still true (same bytes)');
        assert(r.cryptoSignatureValid === false,     'cryptoSignatureValid must be false');
        assert(r.verified             === false,     'verified must be false');
        assert(r.status               === 'TAMPERED','status must be TAMPERED');
        ok('Wrong key → verified=false, cryptoSignatureValid=false (hashMatch=true because bytes unchanged)');
    } catch (e) { fail_('Test 3', e); }

    // ── Test 4: Corrupted / malformed Base64 signature ───────────────────────
    console.log('\nTest 4: Corrupted Base64 signature (no crash)');
    try {
        const r = verifyDocumentBuffer(originalBytes, 'NOT_VALID_BASE64!!!###', publicKeyPem, originalSha256);
        assert(r.verified             === false,     'verified must be false');
        assert(r.cryptoSignatureValid === false,     'cryptoSignatureValid must be false');
        assert(r.status               === 'TAMPERED','status must be TAMPERED');
        ok('Corrupted signature handled cleanly — no crash, verified=false');
    } catch (e) { fail_('Test 4', e); }

    // ── Test 5: Empty signature string ───────────────────────────────────────
    console.log('\nTest 5: Empty signature string (no crash)');
    try {
        const r = verifyDocumentBuffer(originalBytes, '', publicKeyPem, originalSha256);
        assert(r.verified === false, 'verified must be false');
        ok('Empty signature handled cleanly');
    } catch (e) { fail_('Test 5', e); }

    // ── Test 6: Output shape — all required fields present ───────────────────
    console.log('\nTest 6: Output shape validation');
    try {
        const r = verifyDocumentBuffer(originalBytes, signatureB64, publicKeyPem, originalSha256);
        const required = ['verified','status','hashMatch','cryptoSignatureValid','originalSha256','currentSha256'];
        for (const field of required) {
            assert(field in r, `field "${field}" present`);
        }
        ok('All required fields present: ' + required.join(', '));
    } catch (e) { fail_('Test 6', e); }

    // ── Test 7: Different document → different hash → TAMPERED ───────────────
    console.log('\nTest 7: Completely different PDF bytes');
    try {
        const differentBytes = Buffer.from('A completely different PDF. Version 2.0 — modified content.');
        const r = verifyDocumentBuffer(differentBytes, signatureB64, publicKeyPem, originalSha256);
        assert(r.verified === false, 'verified');
        assert(r.status   === 'TAMPERED', 'status');
        ok('Different document correctly identified as TAMPERED');
    } catch (e) { fail_('Test 7', e); }

    // ── Test 8: Two different documents each get own valid signature ──────────
    console.log('\nTest 8: Two documents, each with their own valid signature');
    try {
        const doc2Bytes  = Buffer.from('Second PDF content, different from first.');
        const sig2B64    = signDocumentBuffer(doc2Bytes, encryptedPrivateKey);
        const doc2Sha256 = crypto.createHash('sha256').update(doc2Bytes).digest('hex');

        const r1 = verifyDocumentBuffer(originalBytes, signatureB64, publicKeyPem, originalSha256);
        const r2 = verifyDocumentBuffer(doc2Bytes,    sig2B64,       publicKeyPem, doc2Sha256);
        // Cross-verification should fail
        const rCross = verifyDocumentBuffer(doc2Bytes, signatureB64, publicKeyPem, originalSha256);

        assert(r1.verified    === true,  'doc1 valid');
        assert(r2.verified    === true,  'doc2 valid');
        assert(rCross.verified === false, 'cross-verification fails');
        ok('Doc1 valid, Doc2 valid, cross-verification correctly fails');
    } catch (e) { fail_('Test 8', e); }

} catch (e) {
    fail_('Unexpected top-level error', e);
}

console.log('\n═══════════════════════════════════════════════════════════');
console.log(`  PASSED: ${pass}   FAILED: ${fail}`);
console.log('═══════════════════════════════════════════════════════════\n');

process.exit(fail > 0 ? 1 : 0);
