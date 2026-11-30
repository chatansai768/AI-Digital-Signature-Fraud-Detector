import dotenv from 'dotenv';
import mongoose from 'mongoose';
import AuditLog from './models/AuditLog.js';
import { recordAuditEvent, verifyUserAuditChain } from './services/auditService.js';

dotenv.config();

const TEST_USER_ID = new mongoose.Types.ObjectId();
const TEST_DOC_ID = new mongoose.Types.ObjectId();
const TEST_SIG_ID = new mongoose.Types.ObjectId();

async function cleanup() {
  await AuditLog.collection.deleteMany({ userId: TEST_USER_ID });
}

async function runTests() {
  console.log('═══ Phase 7 Audit Log & Hash-Chain Self-Tests ═══════════');

  const mongoUri = process.env.MONGODB_URI || process.env.MONGO_URI;
  if (!mongoUri) {
    throw new Error('Missing MONGODB_URI / MONGO_URI in .env');
  }

  await mongoose.connect(mongoUri);
  await cleanup();

  let passed = 0;
  let failed = 0;

  const assert = (label, condition) => {
    if (condition) {
      console.log(`  ✓ ${label}`);
      passed++;
    } else {
      console.error(`  ✕ ${label}`);
      failed++;
    }
  };

  try {
    // 1. Record 4 sequential audit events
    const e1 = await recordAuditEvent({
      userId: TEST_USER_ID,
      documentId: TEST_DOC_ID,
      action: 'DOCUMENT_UPLOADED',
      outcome: 'SUCCESS',
      details: 'Uploaded sample_contract.pdf',
      metadata: { originalName: 'sample_contract.pdf', sha256Hash: 'a'.repeat(64) },
    });

    const e2 = await recordAuditEvent({
      userId: TEST_USER_ID,
      action: 'RSA_KEY_GENERATED',
      outcome: 'SUCCESS',
      details: 'Generated 2048-bit RSA key pair',
      metadata: { signatureAlgorithm: 'RSA-PSS' },
    });

    const e3 = await recordAuditEvent({
      userId: TEST_USER_ID,
      documentId: TEST_DOC_ID,
      signatureId: TEST_SIG_ID,
      action: 'DOCUMENT_SIGNED',
      outcome: 'SUCCESS',
      details: 'Signed sample_contract.pdf using RSA-PSS',
      metadata: { originalName: 'sample_contract.pdf', sha256Hash: 'a'.repeat(64), signatureAlgorithm: 'RSA-PSS' },
    });

    const e4 = await recordAuditEvent({
      userId: TEST_USER_ID,
      documentId: TEST_DOC_ID,
      signatureId: TEST_SIG_ID,
      action: 'TAMPERING_DETECTED',
      outcome: 'TAMPERED',
      details: 'Tampering detected on tampered_copy.pdf',
      metadata: { candidateFileName: 'tampered_copy.pdf', sha256Hash: 'b'.repeat(64) },
    });

    assert('Test 1: Sequential numbering (1 → 4)', e1.sequence === 1 && e4.sequence === 4);
    assert('Test 2: Genesis previousHash is 64 zeros', e1.previousHash === '0'.repeat(64));
    assert('Test 3: Hash chaining links entry #2 to entry #1', e2.previousHash === e1.entryHash);
    assert('Test 4: Hash chaining links entry #4 to entry #3', e4.previousHash === e3.entryHash);

    // 2. Verify intact chain
    const intactResult = await verifyUserAuditChain(TEST_USER_ID);
    assert('Test 5: verifyUserAuditChain passes on intact logs', intactResult.valid === true && intactResult.totalEntries === 4);

    // 3. Verify Mongoose immutability hooks block updates & deletes
    let updateBlocked = false;
    try {
      await AuditLog.updateOne({ _id: e2._id }, { $set: { details: 'Altered via Mongoose' } });
    } catch {
      updateBlocked = true;
    }
    assert('Test 6: Mongoose hook blocks AuditLog.updateOne()', updateBlocked);

    let deleteBlocked = false;
    try {
      await AuditLog.deleteOne({ _id: e2._id });
    } catch {
      deleteBlocked = true;
    }
    assert('Test 7: Mongoose hook blocks AuditLog.deleteOne()', deleteBlocked);

    // 4. Simulate direct raw database tampering (bypassing Mongoose hooks)
    await AuditLog.collection.updateOne(
      { _id: e2._id },
      { $set: { details: 'Tampered directly in MongoDB Atlas' } }
    );

    const tamperedResult = await verifyUserAuditChain(TEST_USER_ID);
    assert(
      'Test 8: Detects direct DB tampering at exact sequence #2',
      tamperedResult.valid === false && tamperedResult.brokenAtSequence === 2
    );
  } finally {
    await cleanup();
    await mongoose.disconnect();
  }

  console.log(`═════════════════════════════════════════════════════════`);
  console.log(`  PASSED: ${passed}   FAILED: ${failed}`);
  if (failed > 0) process.exit(1);
}

runTests().catch((err) => {
  console.error('Test runner error:', err);
  process.exit(1);
});