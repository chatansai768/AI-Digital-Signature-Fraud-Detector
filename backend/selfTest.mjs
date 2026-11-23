/**
 * selfTest.mjs — Phase 5 automated self-test (Test 8 from the spec)
 *
 * Tests:
 *   1. RSA key pair generation
 *   2. Private key encryption / decryption
 *   3. Signing PDF bytes
 *   4. Cryptographic self-verification (NOT Phase 6 UI)
 *   5. Different data → different signature
 *   6. Tampered data → verify returns false
 */

import crypto from 'crypto';
import process from 'process';

// Set up fake KEY_ENCRYPTION_SECRET for the test
process.env.KEY_ENCRYPTION_SECRET = crypto.randomBytes(32).toString('hex');

import {
    generateRsaKeyPair,
    encryptPrivateKey,
    decryptPrivateKey,
    signDocumentBuffer,
    verifySelfTest,
    SIGNING_METADATA
} from './services/rsaKeyService.js';

let pass = 0;
let fail = 0;

const ok   = (label) => { console.log(`  ✓  ${label}`); pass++; };
const fail_ = (label, e) => { console.error(`  ✗  ${label}: ${e?.message ?? e}`); fail++; };

// ─── Helper ───────────────────────────────────────────────────────────────────

const assertEq = (a, b, label) => {
    if (a !== b) throw new Error(`Expected "${a}" === "${b}"`);
};

const assertTrue = (val, label) => {
    if (!val) throw new Error(`Expected truthy`);
};

const assertFalse = (val, label) => {
    if (val) throw new Error(`Expected falsy`);
};

// ─── Tests ────────────────────────────────────────────────────────────────────

console.log('\n═══ Phase 5 Self-Test ════════════════════════════════════\n');

// Test 1: Key pair generation
console.log('Test 1: RSA key pair generation');
try {
    const { publicKeyPem, encryptedPrivateKey } = generateRsaKeyPair();

    assertTrue(publicKeyPem.includes('BEGIN PUBLIC KEY'),           'public key PEM header');
    assertTrue(encryptedPrivateKey.length > 100,                    'encrypted envelope non-empty');
    assertFalse(encryptedPrivateKey.includes('BEGIN PRIVATE KEY'),  'encrypted envelope must NOT contain PEM private key');
    ok('Key pair generated — public key in PEM, private key encrypted');
    ok('Encrypted envelope does not contain raw PEM private key');

    // Test 2: Decrypt round-trip
    console.log('\nTest 2: Encrypt/Decrypt round-trip');
    const decrypted = decryptPrivateKey(encryptedPrivateKey);
    assertTrue(decrypted.includes('BEGIN PRIVATE KEY'), 'decrypted is PEM');
    ok('Decrypted private key is valid PEM');

    // Test 3: Sign PDF bytes
    console.log('\nTest 3: RSA-PSS signing of document bytes');
    const fakeDocBytes = Buffer.from('This is a test PDF document content. PDF bytes here.');
    const sigB64 = signDocumentBuffer(fakeDocBytes, encryptedPrivateKey);
    assertTrue(sigB64.length > 100, 'signature non-empty');
    assertTrue(/^[A-Za-z0-9+/=]+$/.test(sigB64), 'signature is Base64');
    ok(`Signature created (${sigB64.length} Base64 chars)`);

    // Confirm it is 256 bytes (2048-bit RSA = 256-byte signature)
    const sigBytes = Buffer.from(sigB64, 'base64').length;
    assertEq(sigBytes, 256, 'signature byte length');
    ok(`Signature length is ${sigBytes} bytes (correct for RSA-${SIGNING_METADATA.rsaKeySize})`);

    // Test 4: Cryptographic self-verification
    console.log('\nTest 4: Self-verification (automated — NOT Phase 6 UI)');
    const isValid = verifySelfTest(fakeDocBytes, sigB64, publicKeyPem);
    assertTrue(isValid, 'verify passes for original data');
    ok('Signature verifies correctly against original bytes');

    // Test 5: Different content → different signature (PSS is probabilistic)
    console.log('\nTest 5: Signing different content');
    const otherDocBytes = Buffer.from('Completely different PDF content.');
    const sigB64_2 = signDocumentBuffer(otherDocBytes, encryptedPrivateKey);
    assertFalse(sigB64 === sigB64_2, 'different content, different signature');
    ok('Different document bytes produce a different signature');

    const isValid2 = verifySelfTest(otherDocBytes, sigB64_2, publicKeyPem);
    assertTrue(isValid2, 'second signature verifies');
    ok('Second signature verifies correctly');

    // Test 6: Tampered bytes → verification fails
    console.log('\nTest 6: Tampered data detection');
    const tamperedBytes = Buffer.from('This is a TAMPERED PDF document content. PDF bytes here.');
    const isTamperedValid = verifySelfTest(tamperedBytes, sigB64, publicKeyPem);
    assertFalse(isTamperedValid, 'tampered bytes must not verify');
    ok('Tampered document bytes correctly fail verification');

    // Test 7: Wrong key → verification fails
    console.log('\nTest 7: Wrong public key → verification fails');
    const { publicKeyPem: wrongPubKey } = generateRsaKeyPair();
    const isWrongKey = verifySelfTest(fakeDocBytes, sigB64, wrongPubKey);
    assertFalse(isWrongKey, 'wrong key must not verify');
    ok('Signature does not verify with a different public key');

    // Test 8: Signing metadata constants
    console.log('\nTest 8: Metadata constants');
    assertEq(SIGNING_METADATA.signatureAlgorithm, 'RSA-PSS',  'alg');
    assertEq(SIGNING_METADATA.hashAlgorithm,      'SHA-256',  'hash');
    assertEq(SIGNING_METADATA.rsaKeySize,          2048,       'key size');
    ok(`Algorithm: ${SIGNING_METADATA.signatureAlgorithm}, Hash: ${SIGNING_METADATA.hashAlgorithm}, Key: ${SIGNING_METADATA.rsaKeySize} bits`);

} catch (e) {
    fail_('Unexpected error', e);
}

// ─── Summary ──────────────────────────────────────────────────────────────────

console.log('\n═══════════════════════════════════════════════════════════');
console.log(`  PASSED: ${pass}   FAILED: ${fail}`);
console.log('═══════════════════════════════════════════════════════════\n');

process.exit(fail > 0 ? 1 : 0);

