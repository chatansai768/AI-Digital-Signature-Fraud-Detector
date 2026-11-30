/**
 * Dashboard.jsx — Phases 2–8
 *
 * Phase 2: auth status, logout
 * Phase 3: PDF upload
 * Phase 4: SHA-256 hash display
 * Phase 5: Sign Document button + signing result display
 * Phase 6: Verify Signature (stored doc) + Document Tampering Detection (candidate PDF)
 * Phase 7: Signing History table + Tamper-Evident Audit Log viewer with chain verification
 * Phase 8: AI behavioral risk scoring and security alerts
 *
 * SCOPE NOTE:
 *   RSA-PSS verification proves CONTENT integrity and signing-key possession.
 *   It does NOT detect misuse of a legitimately-held private key — that is Phase 8 (AI).
 */

import React, { useCallback, useContext, useEffect, useRef, useState } from 'react';
import { AuthContext } from '../context/AuthContext';
import api from '../services/api';
import {
    Activity,
    AlertTriangle,
    BrainCircuit,
    Check,
    Clock3,
    FileText,
    LogOut,
    RefreshCw,
    ShieldAlert,
    Upload,
    User
} from 'lucide-react';

const MAX_FILE_SIZE = 10 * 1024 * 1024;

// ─── Utility functions ────────────────────────────────────────────────────────

const getRequestErrorMessage = (error, action) => {
    if (error?.response?.status === 401 || error?.response?.status === 403) {
        return 'Your session could not be verified. Please log in again.';
    }
    if (!error?.response) {
        return `Unable to ${action} because of a network error. Check your connection and try again.`;
    }
    if (error.response.status === 413) {
        return 'This PDF is larger than the 10 MB upload limit.';
    }
    return error.response?.data?.message || `We couldn't ${action}. Please try again.`;
};

const formatFileSize = (bytes) => {
    if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1).replace(/\.0$/, '')} MB`;
};

const formatDate = (dateValue) => {
    const date = new Date(dateValue);
    return Number.isNaN(date.getTime())
        ? 'Date unavailable'
        : new Intl.DateTimeFormat('en-GB', {
              day: '2-digit', month: '2-digit', year: 'numeric',
              hour: '2-digit', minute: '2-digit'
          }).format(date);
};

const fetchDocuments = async () => {
    const { data } = await api.get('/documents');
    return Array.isArray(data.documents) ? data.documents : [];
};

// ─── Sub-components ───────────────────────────────────────────────────────────

/** SHA-256 fingerprint row with copy button (Phase 4) */
const HashRow = ({ hash }) => {
    const [copyStatus, setCopyStatus] = useState('idle');
    const handleCopy = async () => {
        if (!hash) return;
        try { await navigator.clipboard.writeText(hash); setCopyStatus('copied'); }
        catch { setCopyStatus('error'); }
        finally { setTimeout(() => setCopyStatus('idle'), 2000); }
    };
    if (!hash) return (
        <span className="hash-row hash-unavailable">
            SHA-256: Hash unavailable — upload again to calculate it.
        </span>
    );
    return (
        <span className="hash-row">
            <span className="hash-label">SHA-256:</span>
            <code className="hash-value" title={hash}>{hash.slice(0, 16)}…{hash.slice(-8)}</code>
            <button type="button" className="copy-hash-btn" onClick={handleCopy}
                aria-label="Copy full SHA-256 hash" title="Copy full hash">
                {copyStatus === 'copied' ? '✓ Copied' : copyStatus === 'error' ? '✗ Failed' : 'Copy'}
            </button>
        </span>
    );
};

/** Phase 5: Signing metadata panel */
const SignatureResult = ({ result }) => {
    const [showSig, setShowSig] = useState(false);
    const [copySig, setCopySig] = useState('idle');
    const handleCopySig = async () => {
        try { await navigator.clipboard.writeText(result.signatureB64); setCopySig('copied'); }
        catch { setCopySig('error'); }
        finally { setTimeout(() => setCopySig('idle'), 2000); }
    };
    return (
        <div className="signature-result">
            <p className="sig-success-msg">
                ✓ {result.alreadySigned
                    ? 'Document was previously signed.'
                    : 'Digital signature created successfully using RSA-PSS with SHA-256.'}
            </p>
            <table className="sig-table"><tbody>
                <tr><td>Status</td><td><span className="sig-status-badge">{result.status}</span></td></tr>
                <tr><td>Signature Algorithm</td><td>{result.signatureAlgorithm}</td></tr>
                <tr><td>Hash Algorithm</td><td>{result.hashAlgorithm}</td></tr>
                <tr><td>RSA Key Size</td><td>{result.rsaKeySize} bits</td></tr>
                <tr><td>SHA-256 Hash</td><td><code className="hash-value" title={result.sha256Hash}>{result.sha256Hash?.slice(0, 16)}…{result.sha256Hash?.slice(-8)}</code></td></tr>
                <tr><td>Signed At</td><td>{formatDate(result.signedAt)}</td></tr>
                <tr><td>Signature ID</td><td><code style={{fontSize:'0.7rem'}}>{result.signatureId}</code></td></tr>
            </tbody></table>
            <div className="sig-raw-section">
                <button type="button" className="copy-hash-btn" onClick={() => setShowSig(v => !v)}>
                    {showSig ? 'Hide' : 'Show'} RSA Signature
                </button>
                {showSig && (<>
                    <button type="button" className="copy-hash-btn" onClick={handleCopySig} style={{marginLeft:'0.5rem'}}>
                        {copySig === 'copied' ? '✓ Copied' : 'Copy Signature'}
                    </button>
                    <pre className="sig-raw">{result.signatureB64}</pre>
                </>)}
            </div>
        </div>
    );
};

/**
 * Phase 6: Verification result panel
 * Shows the outcome of either Verify Signature or Tampering Detection.
 */
const VerificationResult = ({ result, candidateFileName }) => {
    const isValid = result.verified;
    const v = result.verification;
    return (
        <div className={`verify-result ${isValid ? 'verify-valid' : 'verify-tampered'}`}>
            <p className="verify-verdict">
                {isValid
                    ? '✓ VALID — Authentic & Unmodified'
                    : '✕ TAMPERED — Signature Verification Failed'}
            </p>
            {!isValid && (
                <p className="verify-warning">
                    ⚠ This document appears to have been modified after signing.
                    Do not trust its contents as the original signed version.
                </p>
            )}
            <table className="sig-table"><tbody>
                {candidateFileName && (
                    <>
                        <tr><td>Original Filename</td><td>{v.originalName}</td></tr>
                        <tr><td>Candidate Filename</td><td>{candidateFileName}</td></tr>
                    </>
                )}
                <tr><td>Hash Check</td>
                    <td><span className={v.hashMatch ? 'check-pass' : 'check-fail'}>
                        {v.hashMatch ? '✓ Match' : '✕ Mismatch'}
                    </span></td></tr>
                <tr><td>RSA-PSS Signature</td>
                    <td><span className={v.cryptoSignatureValid ? 'check-pass' : 'check-fail'}>
                        {v.cryptoSignatureValid ? '✓ Passed' : '✕ Failed'}
                    </span></td></tr>
                <tr><td>Original SHA-256</td>
                    <td><code className="hash-value" title={v.originalSha256}>{v.originalSha256?.slice(0,16)}…{v.originalSha256?.slice(-8)}</code></td></tr>
                <tr><td>Current SHA-256</td>
                    <td><code className={`hash-value ${v.hashMatch ? '' : 'hash-mismatch'}`} title={v.currentSha256}>
                        {v.currentSha256?.slice(0,16)}…{v.currentSha256?.slice(-8)}
                    </code></td></tr>
                <tr><td>Algorithm</td><td>{v.signatureAlgorithm} / {v.hashAlgorithm}</td></tr>
                <tr><td>Signed At</td><td>{formatDate(v.signedAt)}</td></tr>
                <tr><td>Verified At</td><td>{formatDate(v.verifiedAt)}</td></tr>
            </tbody></table>
        </div>
    );
};

/**
 * DocumentCard — renders one document with upload info, SHA-256, signing,
 * and Phase 6 "Verify Signature" button.
 */
const DocumentCard = ({ document, onActivityComplete }) => {
    const [signing,       setSigning]      = useState(false);
    const [signError,     setSignError]    = useState('');
    const [signResult,    setSignResult]   = useState(null);

    const [verifying,     setVerifying]    = useState(false);
    const [verifyError,   setVerifyError]  = useState('');
    const [verifyResult,  setVerifyResult] = useState(null);

    const isSigned = document.status === 'SIGNED' || signResult !== null;

    const handleSign = async () => {
        setSignError('');
        setSigning(true);
        try {
            const { data } = await api.post(`/signing/${document.id}`, {}, { withCredentials: true });
            setSignResult(data.signature);
            onActivityComplete();
        } catch (err) {
            setSignError(getRequestErrorMessage(err, 'sign this document'));
        } finally {
            setSigning(false);
        }
    };

    const handleVerify = async () => {
        setVerifyError('');
        setVerifyResult(null);
        setVerifying(true);
        try {
            const { data } = await api.post(`/verification/stored/${document.id}`, {}, { withCredentials: true });
            setVerifyResult(data);
            onActivityComplete();
        } catch (err) {
            setVerifyError(getRequestErrorMessage(err, 'verify this document'));
        } finally {
            setVerifying(false);
        }
    };

    return (
        <article className="document-item">
            <div className="doc-info">
                <span className="doc-name">{document.originalName}</span>
                <span className="doc-meta">
                    <span>
                        {document.mimeType === 'application/pdf' ? 'PDF' : document.mimeType || 'Unknown'}
                        {' • '}{formatFileSize(document.fileSize)}
                    </span>
                    <span>Uploaded: {formatDate(document.createdAt)}</span>
                </span>
                <HashRow hash={document.sha256Hash} />
                {signResult && <SignatureResult result={signResult} />}
                {signError && <p className="status-message error" role="alert" style={{marginTop:'0.5rem'}}>{signError}</p>}

                {/* Phase 6: Verification result */}
                {verifyResult && <VerificationResult result={verifyResult} />}
                {verifyError  && <p className="status-message error" role="alert" style={{marginTop:'0.5rem'}}>{verifyError}</p>}
            </div>

            <div className="doc-actions-col">
                <span className={`doc-status status-${document.status?.toLowerCase()}`}>
                    {document.status || 'UPLOADED'}
                </span>

                {/* Sign button (Phase 5) */}
                {!signResult && (
                    <button
                        type="button"
                        className={`sign-btn ${isSigned ? 'sign-btn--signed' : ''}`}
                        onClick={handleSign}
                        disabled={signing || isSigned}
                        title={isSigned ? 'Already signed' : 'Sign with your RSA private key'}
                    >
                        {signing ? 'Signing…' : isSigned ? '✓ Signed' : 'Sign Document'}
                    </button>
                )}

                {/* Verify button (Phase 6) — only for signed documents */}
                {isSigned && (
                    <button
                        type="button"
                        className="verify-btn"
                        onClick={handleVerify}
                        disabled={verifying}
                        title="Verify stored document against its RSA-PSS signature"
                    >
                        {verifying ? 'Verifying…' : '🔍 Verify Signature'}
                    </button>
                )}
            </div>
        </article>
    );
};

/**
 * Phase 6: TamperingDetection panel
 * User selects a signed document, uploads a candidate PDF, sees verdict.
 */
const TamperingDetection = ({ documents, onActivityComplete, onTamperDetected }) => {
    const signedDocs = documents.filter(d => d.status === 'SIGNED');

    const [selectedDocId,    setSelectedDocId]    = useState('');
    const [candidateFile,    setCandidateFile]    = useState(null);
    const [checking,         setChecking]         = useState(false);
    const [checkError,       setCheckError]       = useState('');
    const [checkResult,      setCheckResult]      = useState(null);
    const fileInputRef = useRef(null);

    const handleFileChange = (e) => {
        const file = e.target.files?.[0];
        setCheckError('');
        setCheckResult(null);
        if (!file) { setCandidateFile(null); return; }
        const isPdf = file.name.toLowerCase().endsWith('.pdf')
            && (!file.type || file.type === 'application/pdf');
        if (!isPdf) {
            setCheckError('Please choose a PDF file.');
            setCandidateFile(null);
            e.target.value = '';
            return;
        }
        if (file.size > MAX_FILE_SIZE) {
            setCheckError('The candidate PDF is larger than 10 MB.');
            setCandidateFile(null);
            e.target.value = '';
            return;
        }
        setCandidateFile(file);
    };

    const handleCheck = async () => {
        if (!selectedDocId) { setCheckError('Please select a signed document.'); return; }
        if (!candidateFile) { setCheckError('Please choose a candidate PDF file.'); return; }

        setChecking(true);
        setCheckError('');
        setCheckResult(null);

        const formData = new FormData();
        formData.append('candidatePdf', candidateFile);

        try {
            const { data } = await api.post(`/verification/upload/${selectedDocId}`, formData, { withCredentials: true });
            setCheckResult({ data, candidateName: candidateFile.name });
            if (data.status === 'TAMPERED') {
                onTamperDetected({
                    source: 'candidate',
                    documentId: selectedDocId,
                    documentName: data.verification?.originalName
                        || signedDocs.find((doc) => doc.id === selectedDocId)?.originalName
                        || 'Signed document',
                    candidateFileName: candidateFile.name,
                    expectedHash: data.verification?.originalSha256,
                    actualHash: data.verification?.currentSha256,
                    hashMatch: data.verification?.hashMatch,
                    reason: data.message,
                    riskScore: data.verification?.riskScore ?? 75,
                    detectedAt: data.verification?.verifiedAt || new Date().toISOString(),
                    triggerAction: 'TAMPERING_DETECTED',
                    emailNotification: data.emailNotification ?? null
                });
            }
            onActivityComplete();
        } catch (err) {
            setCheckError(getRequestErrorMessage(err, 'check this PDF for tampering'));
        } finally {
            setChecking(false);
        }
    };

    if (signedDocs.length === 0) {
        return (
            <div className="tamper-section">
                <h3 id="tamper-heading">Verify / Check PDF for Tampering</h3>
                <div className="empty-state" style={{padding:'1.5rem 0'}}>
                    <FileText size={28} className="empty-icon" />
                    <p>No signed documents yet. Upload and sign a PDF document first.</p>
                </div>
            </div>
        );
    }

    return (
        <div className="tamper-section">
            <h3 id="tamper-heading">Verify / Check PDF for Tampering</h3>
            <p className="tamper-description">
                Select one of your signed documents and upload a candidate PDF (e.g. a copy or
                a potentially modified file) to check whether it matches the original signature.
            </p>

            <div className="tamper-form">
                {/* Step 1: Select signed document */}
                <div className="tamper-field">
                    <label htmlFor="tamper-doc-select">Select Signed Document</label>
                    <select
                        id="tamper-doc-select"
                        className="tamper-select"
                        value={selectedDocId}
                        onChange={e => { setSelectedDocId(e.target.value); setCheckResult(null); setCheckError(''); }}
                        disabled={checking}
                    >
                        <option value="">— choose a document —</option>
                        {signedDocs.map(d => (
                            <option key={d.id} value={d.id}>
                                {d.originalName} ({d.sha256Hash?.slice(0,8)}…)
                            </option>
                        ))}
                    </select>
                </div>

                {/* Step 2: Upload candidate PDF */}
                <div className="tamper-field">
                    <label htmlFor="candidate-pdf-input">Upload Candidate PDF</label>
                    <div className="file-input-wrapper">
                        <input
                            ref={fileInputRef}
                            id="candidate-pdf-input"
                            type="file"
                            accept="application/pdf"
                            onChange={handleFileChange}
                            disabled={checking}
                            hidden
                        />
                        <button type="button" className="test-button"
                            onClick={() => fileInputRef.current?.click()} disabled={checking}>
                            Choose PDF
                        </button>
                        {candidateFile && (
                            <span style={{marginLeft:'0.75rem', fontSize:'0.8rem', color:'#94a3b8'}}>
                                {candidateFile.name} ({formatFileSize(candidateFile.size)})
                            </span>
                        )}
                    </div>
                </div>

                {/* Error / Check button */}
                {checkError && <p className="status-message error" role="alert">{checkError}</p>}

                <button
                    type="button"
                    className="sign-btn tamper-check-btn"
                    onClick={handleCheck}
                    disabled={checking || !selectedDocId || !candidateFile}
                >
                    {checking ? 'Checking…' : '🔍 Check for Tampering'}
                </button>
            </div>

            {/* Result */}
            {checkResult && (
                <VerificationResult
                    result={checkResult.data}
                    candidateFileName={checkResult.candidateName}
                />
            )}
        </div>
    );
};

// ─── Phase 7: Signing History ─────────────────────────────────────────────────

/**
 * SigningHistory — table of all documents signed by the logged-in user.
 */
const SigningHistory = ({ refreshTrigger }) => {
    const [history,  setHistory]  = useState([]);
    const [loading,  setLoading]  = useState(true);
    const [error,    setError]    = useState('');
    const [copyHash, setCopyHash] = useState({});

    const load = useCallback(async () => {
        setLoading(true);
        setError('');
        try {
            const { data } = await api.get('/audit/signing-history');
            setHistory(Array.isArray(data.history) ? data.history : []);
        } catch (err) {
            setError(getRequestErrorMessage(err, 'load signing history'));
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => { load(); }, [load, refreshTrigger]);

    const handleCopyHash = async (hash, id) => {
        try {
            await navigator.clipboard.writeText(hash);
            setCopyHash(prev => ({ ...prev, [id]: 'copied' }));
        } catch {
            setCopyHash(prev => ({ ...prev, [id]: 'error' }));
        }
        setTimeout(() => setCopyHash(prev => ({ ...prev, [id]: undefined })), 2000);
    };

    const statusClass = (s) =>
        s === 'VALID'    ? 'audit-badge audit-badge--success' :
        s === 'TAMPERED' ? 'audit-badge audit-badge--tampered' :
                           'audit-badge audit-badge--neutral';

    return (
        <section className="audit-section" aria-labelledby="signing-history-heading">
            <div className="audit-section-header">
                <h3 id="signing-history-heading">📄 Signing History</h3>
                <button type="button" className="audit-refresh-btn" onClick={load} disabled={loading}>
                    {loading ? 'Loading…' : '↺ Refresh'}
                </button>
            </div>

            {error && <p className="status-message error" role="alert">{error}</p>}

            {loading ? (
                <p className="audit-loading">Loading signing history…</p>
            ) : history.length === 0 ? (
                <div className="empty-state">
                    <FileText size={28} className="empty-icon" />
                    <p>No signed documents yet. Upload and sign a PDF document first.</p>
                </div>
            ) : (
                <div className="audit-table-wrap">
                    <table className="audit-table">
                        <thead>
                            <tr>
                                <th>Document</th>
                                <th>SHA-256 Hash</th>
                                <th>Algorithm</th>
                                <th>Signed At</th>
                                <th>Verification</th>
                            </tr>
                        </thead>
                        <tbody>
                            {history.map(item => (
                                <tr key={String(item.signatureId)}>
                                    <td className="audit-doc-name">{item.originalName}</td>
                                    <td>
                                        <span className="hash-row">
                                            <code className="hash-value" title={item.sha256Hash}>
                                                {item.sha256Hash?.slice(0,12)}…{item.sha256Hash?.slice(-6)}
                                            </code>
                                            <button
                                                type="button"
                                                className="copy-hash-btn"
                                                onClick={() => handleCopyHash(item.sha256Hash, item.signatureId)}
                                                title="Copy full SHA-256 hash"
                                            >
                                                {copyHash[item.signatureId] === 'copied' ? '✓' :
                                                 copyHash[item.signatureId] === 'error'  ? '✗' : 'Copy'}
                                            </button>
                                        </span>
                                    </td>
                                    <td>
                                        <code className="audit-algo">
                                            {item.signatureAlgorithm} / {item.rsaKeySize}-bit
                                        </code>
                                    </td>
                                    <td>{formatDate(item.signedAt)}</td>
                                    <td>
                                        <span className={statusClass(item.lastVerificationStatus)}>
                                            {item.lastVerificationStatus}
                                        </span>
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
        </section>
    );
};

// ─── Phase 7: Audit Log Viewer ─────────────────────────────────────────────────

const ACTION_LABELS = {
    USER_LOGIN:                   '🔑 Login',
    DOCUMENT_UPLOADED:            '📤 Upload',
    RSA_KEY_GENERATED:            '🔐 Key Generated',
    DOCUMENT_SIGNED:              '✍ Signed',
    SIGNATURE_VERIFIED_STORED:    '✓ Verified (Stored)',
    SIGNATURE_VERIFIED_CANDIDATE: '✓ Verified (Candidate)',
    TAMPERING_DETECTED:           '⚠ Tampering Detected'
};

const AuditLogViewer = () => {
    const [logs,       setLogs]       = useState([]);
    const [loading,    setLoading]    = useState(true);
    const [error,      setError]      = useState('');
    const [page,       setPage]       = useState(1);
    const [totalPages, setTotalPages] = useState(1);
    const [total,      setTotal]      = useState(0);
    const [filterAction,  setFilterAction]  = useState('');
    const [filterOutcome, setFilterOutcome] = useState('');
    const [chainResult,   setChainResult]   = useState(null);
    const [chainLoading,  setChainLoading]  = useState(false);

    const fetchLogs = useCallback(async (p, action, outcome) => {
        const pg  = p       !== undefined ? p       : page;
        const act = action  !== undefined ? action  : filterAction;
        const out = outcome !== undefined ? outcome : filterOutcome;
        setLoading(true);
        setError('');
        try {
            const params = new URLSearchParams({ page: pg, limit: 15 });
            if (act) params.set('action',  act);
            if (out) params.set('outcome', out);
            const { data } = await api.get(`/audit/logs?${params.toString()}`);
            setLogs(Array.isArray(data.logs) ? data.logs : []);
            setTotalPages(data.pagination?.totalPages || 1);
            setTotal(data.pagination?.total || 0);
            setPage(pg);
        } catch (err) {
            setError(getRequestErrorMessage(err, 'load audit logs'));
        } finally {
            setLoading(false);
        }
    }, [page, filterAction, filterOutcome]);

    useEffect(() => { fetchLogs(1, '', ''); }, []);   // initial load only — eslint-disable-line

    const handleFilterChange = () => { fetchLogs(1, filterAction, filterOutcome); };

    const handleVerifyChain = async () => {
        setChainLoading(true);
        setChainResult(null);
        try {
            const { data } = await api.get('/audit/verify-chain');
            setChainResult(data);
        } catch (err) {
            setChainResult({ valid: false, message: getRequestErrorMessage(err, 'verify chain') });
        } finally {
            setChainLoading(false);
        }
    };

    const outcomeClass = (outcome) =>
        outcome === 'SUCCESS'  ? 'audit-badge audit-badge--success' :
        outcome === 'TAMPERED' ? 'audit-badge audit-badge--tampered' :
                                  'audit-badge audit-badge--failure';

    return (
        <section className="audit-section" aria-labelledby="audit-log-heading">
            <div className="audit-section-header">
                <h3 id="audit-log-heading">🔗 Tamper-Evident Audit Log</h3>
                <button
                    type="button"
                    className="audit-chain-btn"
                    onClick={handleVerifyChain}
                    disabled={chainLoading}
                >
                    {chainLoading ? 'Verifying…' : '🔍 Verify Audit Chain Integrity'}
                </button>
            </div>

            {/* Chain Integrity Banner */}
            {chainResult && (
                <div className={`chain-banner ${chainResult.valid ? 'chain-banner--ok' : 'chain-banner--broken'}`}>
                    {chainResult.valid
                        ? `✓ Audit Log Chain Verified — ${chainResult.totalEntries} entries intact`
                        : `✕ Audit Log Tampering Detected at Entry #${chainResult.brokenAtSequence}`}
                    <span className="chain-banner-msg"> — {chainResult.message}</span>
                </div>
            )}

            {/* Filters */}
            <div className="audit-filters">
                <select
                    className="tamper-select"
                    value={filterAction}
                    onChange={e => setFilterAction(e.target.value)}
                    aria-label="Filter by action"
                >
                    <option value="">All Actions</option>
                    {Object.entries(ACTION_LABELS).map(([val, label]) => (
                        <option key={val} value={val}>{label}</option>
                    ))}
                </select>
                <select
                    className="tamper-select"
                    value={filterOutcome}
                    onChange={e => setFilterOutcome(e.target.value)}
                    aria-label="Filter by outcome"
                >
                    <option value="">All Outcomes</option>
                    <option value="SUCCESS">SUCCESS</option>
                    <option value="TAMPERED">TAMPERED</option>
                    <option value="FAILURE">FAILURE</option>
                </select>
                <button type="button" className="audit-refresh-btn" onClick={handleFilterChange} disabled={loading}>
                    Apply Filter
                </button>
            </div>

            {error && <p className="status-message error" role="alert">{error}</p>}

            {loading ? (
                <p className="audit-loading">Loading audit logs…</p>
            ) : logs.length === 0 ? (
                <div className="empty-state">
                    <FileText size={28} className="empty-icon" />
                    <p>No audit log entries found{filterAction || filterOutcome ? ' matching the selected filters' : ''}.</p>
                </div>
            ) : (
                <>
                    <p className="audit-count">{total} total entries</p>
                    <div className="audit-table-wrap">
                        <table className="audit-table">
                            <thead>
                                <tr>
                                    <th>#</th>
                                    <th>Event</th>
                                    <th>Outcome</th>
                                    <th>Timestamp</th>
                                    <th>Summary</th>
                                    <th>Entry Hash</th>
                                </tr>
                            </thead>
                            <tbody>
                                {logs.map(log => (
                                    <tr key={log._id} className={log.outcome === 'TAMPERED' ? 'audit-row--tampered' : ''}>
                                        <td className="audit-seq">#{log.sequence}</td>
                                        <td>
                                            <span className="audit-action-label">
                                                {ACTION_LABELS[log.action] || log.action}
                                            </span>
                                        </td>
                                        <td>
                                            <span className={outcomeClass(log.outcome)}>{log.outcome}</span>
                                        </td>
                                        <td className="audit-ts">{formatDate(log.createdAt)}</td>
                                        <td className="audit-details">{log.details}</td>
                                        <td>
                                            <code className="audit-hash" title={log.entryHash}>
                                                {log.entryHash?.slice(0,10)}…
                                            </code>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>

                    {/* Pagination */}
                    {totalPages > 1 && (
                        <div className="audit-pagination">
                            <button
                                type="button"
                                className="audit-refresh-btn"
                                onClick={() => fetchLogs(page - 1, filterAction, filterOutcome)}
                                disabled={page <= 1 || loading}
                            >
                                ← Previous
                            </button>
                            <span className="audit-page-info">Page {page} of {totalPages}</span>
                            <button
                                type="button"
                                className="audit-refresh-btn"
                                onClick={() => fetchLogs(page + 1, filterAction, filterOutcome)}
                                disabled={page >= totalPages || loading}
                            >
                                Next →
                            </button>
                        </div>
                    )}
                </>
            )}
        </section>
    );
};

// ─── Phase 8: AI risk and security alerts ────────────────────────────────────

const FEATURE_METRICS = [
    ['events_last_1h', 'Events (last hour)'],
    ['signs_last_1h', 'Signatures (last hour)'],
    ['tamper_count_24h', 'Tamper events (24h)'],
    ['failure_ratio_24h', 'Failure ratio (24h)'],
    ['off_hours_ratio', 'Off-hours activity'],
    ['unique_ips_24h', 'Unique IPs (24h)'],
    ['unique_user_agents_24h', 'User agents (24h)'],
    ['min_inter_event_seconds', 'Shortest event interval']
];

const formatFeatureValue = (key, value) => {
    if (!Number.isFinite(value)) return '—';
    if (key === 'failure_ratio_24h' || key === 'off_hours_ratio') {
        return `${Math.round(value * 100)}%`;
    }
    if (key === 'min_inter_event_seconds') {
        return `${value.toLocaleString(undefined, { maximumFractionDigits: 1 })} sec`;
    }
    return value.toLocaleString();
};

const AnomalyAndAlerts = ({ refreshTrigger, onHighAlert }) => {
    const [assessment, setAssessment] = useState(null);
    const [alerts, setAlerts] = useState([]);
    const [openAlertCount, setOpenAlertCount] = useState(0);
    const [loading, setLoading] = useState(true);
    const [scanning, setScanning] = useState(false);
    const [acknowledgingId, setAcknowledgingId] = useState('');
    const [statusError, setStatusError] = useState('');
    const [alertsError, setAlertsError] = useState('');
    const [scanError, setScanError] = useState('');

    const loadAnomalyData = useCallback(async () => {
        setLoading(true);
        setStatusError('');
        setAlertsError('');

        const [statusResult, alertsResult] = await Promise.allSettled([
            api.get('/anomaly/status'),
            api.get('/anomaly/alerts')
        ]);
        let latestAlerts = [];

        if (statusResult.status === 'fulfilled') {
            setAssessment(statusResult.value.data.latestAssessment || null);
            setOpenAlertCount(statusResult.value.data.openAlerts || 0);
        } else {
            setStatusError(getRequestErrorMessage(statusResult.reason, 'load AI risk status'));
        }

        if (alertsResult.status === 'fulfilled') {
            latestAlerts = Array.isArray(alertsResult.value.data.alerts)
                ? alertsResult.value.data.alerts
                : [];
            setAlerts(latestAlerts);
        } else {
            setAlertsError(getRequestErrorMessage(alertsResult.reason, 'load security alerts'));
        }

        setLoading(false);
        return latestAlerts;
    }, []);

    useEffect(() => {
        loadAnomalyData();
    }, [loadAnomalyData, refreshTrigger]);

    const handleRiskScan = async () => {
        setScanning(true);
        setScanError('');
        const previousAlertIds = new Set(alerts.map((alert) => String(alert._id)));
        try {
            const { data } = await api.post('/anomaly/evaluate');
            setAssessment(data.assessment);
            const latestAlerts = await loadAnomalyData();
            if (data.assessment?.riskLevel === 'HIGH') {
                const newHighAlert = latestAlerts.find((alert) =>
                    alert.severity === 'HIGH' && !previousAlertIds.has(String(alert._id))
                );
                onHighAlert(newHighAlert || {
                    severity: 'HIGH',
                    status: 'OPEN',
                    riskScore: data.assessment.riskScore,
                    title: 'High-risk signing activity detected',
                    documentName: 'Recent account activity',
                    documentId: null,
                    triggerAction: 'MANUAL_EVALUATION',
                    reasons: data.assessment.reasons,
                    createdAt: data.assessment.createdAt || new Date().toISOString(),
                    emailNotified: null,
                    emailRecipient: null,
                    emailReason: null
                });
            }
        } catch (error) {
            setScanError(getRequestErrorMessage(error, 'run the AI risk scan'));
        } finally {
            setScanning(false);
        }
    };

    const handleAcknowledge = async (alertId) => {
        setAcknowledgingId(alertId);
        setAlertsError('');
        try {
            await api.patch(`/anomaly/alerts/${alertId}/acknowledge`);
            await loadAnomalyData();
        } catch (error) {
            setAlertsError(getRequestErrorMessage(error, 'acknowledge this alert'));
        } finally {
            setAcknowledgingId('');
        }
    };

    const riskLevel = assessment?.riskLevel?.toLowerCase();
    const riskScore = Number.isFinite(assessment?.riskScore)
        ? Math.max(0, Math.min(100, assessment.riskScore))
        : 0;
    const engineLabel = assessment?.engine === 'isolation_forest'
        ? 'Isolation Forest'
        : assessment?.engine === 'local_heuristic'
            ? 'Fallback heuristic'
            : 'Waiting for first scan';

    return (
        <div className="phase8-panels">
            <section className="anomaly-panel" aria-labelledby="anomaly-heading">
                <div className="anomaly-panel-header">
                    <div>
                        <h3 id="anomaly-heading"><BrainCircuit size={20} /> AI Fraud &amp; Anomaly Detection</h3>
                        <p className="anomaly-panel-description">
                            Behavioral risk scoring based on recent signing and audit activity.
                        </p>
                    </div>
                    <button
                        type="button"
                        className="audit-refresh-btn"
                        onClick={loadAnomalyData}
                        disabled={loading}
                    >
                        <RefreshCw size={14} /> {loading ? 'Refreshing…' : 'Refresh'}
                    </button>
                </div>

                {statusError && <p className="status-message error" role="alert">{statusError}</p>}
                {scanError && <p className="status-message error" role="alert">{scanError}</p>}

                <div className="anomaly-actions">
                    <button
                        type="button"
                        className="anomaly-scan-btn"
                        onClick={handleRiskScan}
                        disabled={scanning}
                    >
                        <Activity size={16} />
                        {scanning ? 'Scanning…' : 'Run AI Risk Scan'}
                    </button>
                    <span className={`anomaly-engine-status ${assessment?.engine === 'local_heuristic' ? 'is-fallback' : ''}`}>
                        <span className="anomaly-engine-dot" />
                        Engine: {engineLabel}
                    </span>
                </div>

                {loading && !assessment ? (
                    <p className="audit-loading">Loading AI risk status…</p>
                ) : assessment ? (
                    <>
                        <div className="anomaly-summary">
                            <div className="anomaly-score-card">
                                <span className="anomaly-card-label">Risk Score</span>
                                <strong className="anomaly-score-value">{riskScore}<span>/100</span></strong>
                                <div
                                    className="anomaly-score-track"
                                    role="progressbar"
                                    aria-label="Risk score"
                                    aria-valuemin={0}
                                    aria-valuemax={100}
                                    aria-valuenow={riskScore}
                                >
                                    <span
                                        className={`anomaly-score-fill ${riskLevel ? `risk-${riskLevel}` : ''}`}
                                        style={{ width: `${riskScore}%` }}
                                    />
                                </div>
                            </div>
                            <div className="anomaly-summary-details">
                                <div className="anomaly-summary-row">
                                    <span>Risk level</span>
                                    <span className={`risk-level-badge risk-level-${riskLevel || 'unknown'}`}>
                                        {assessment.riskLevel || 'UNKNOWN'}
                                    </span>
                                </div>
                                <div className="anomaly-summary-row">
                                    <span>Classification</span>
                                    <span className={`anomaly-classification ${assessment.isAnomaly ? 'is-anomaly' : 'is-normal'}`}>
                                        {assessment.isAnomaly ? <AlertTriangle size={15} /> : <Check size={15} />}
                                        {assessment.isAnomaly ? 'Anomaly detected' : 'No anomaly detected'}
                                    </span>
                                </div>
                                <div className="anomaly-summary-row">
                                    <span>ML anomaly score</span>
                                    <strong>{Number.isFinite(assessment.mlAnomalyScore) ? `${assessment.mlAnomalyScore}/100` : '—'}</strong>
                                </div>
                                <div className="anomaly-summary-row">
                                    <span>Assessment engine</span>
                                    <strong>{engineLabel}</strong>
                                </div>
                            </div>
                        </div>

                        <div className="anomaly-subsection">
                            <h4>Behavioral Features</h4>
                            <div className="anomaly-feature-grid">
                                {FEATURE_METRICS.map(([key, label]) => (
                                    <div className="anomaly-feature-card" key={key}>
                                        <span>{label}</span>
                                        <strong>{formatFeatureValue(key, assessment.features?.[key])}</strong>
                                    </div>
                                ))}
                            </div>
                        </div>

                        <div className="anomaly-subsection">
                            <h4>Why this assessment?</h4>
                            {Array.isArray(assessment.reasons) && assessment.reasons.length > 0 ? (
                                <ul className="anomaly-reasons">
                                    {assessment.reasons.map((reason, index) => <li key={`${index}-${reason}`}>{reason}</li>)}
                                </ul>
                            ) : (
                                <p className="anomaly-empty-copy">No explanation was returned for this assessment.</p>
                            )}
                        </div>
                    </>
                ) : (
                    <div className="anomaly-empty-state">
                        <Activity size={22} />
                        <p>No risk assessment yet. Run a scan to analyze your recent activity.</p>
                    </div>
                )}
            </section>

            <section className="anomaly-panel security-alerts-panel" aria-labelledby="security-alerts-heading">
                <div className="anomaly-panel-header">
                    <div>
                        <h3 id="security-alerts-heading"><AlertTriangle size={19} /> Security Alerts</h3>
                        <p className="anomaly-panel-description">
                            {openAlertCount} open alert{openAlertCount === 1 ? '' : 's'} · showing your latest alerts
                        </p>
                    </div>
                    <span className="anomaly-alert-count">{openAlertCount} open</span>
                </div>

                {alertsError && <p className="status-message error" role="alert">{alertsError}</p>}
                {loading && alerts.length === 0 ? (
                    <p className="audit-loading">Loading security alerts…</p>
                ) : alerts.length === 0 ? (
                    <div className="anomaly-empty-state">
                        <ShieldAlert size={22} />
                        <p>No security alerts to display.</p>
                    </div>
                ) : (
                    <div className="security-alert-list">
                        {alerts.map((alert) => (
                            <article className={`security-alert-card alert-${alert.severity?.toLowerCase()}`} key={alert._id}>
                                <div className="security-alert-header">
                                    <div>
                                        <span className={`alert-severity-badge alert-severity-${alert.severity?.toLowerCase()}`}>
                                            {alert.severity}
                                        </span>
                                        <span className={`alert-status-badge alert-status-${alert.status?.toLowerCase()}`}>
                                            {alert.status}
                                        </span>
                                    </div>
                                    {alert.status === 'OPEN' && (
                                        <button
                                            type="button"
                                            className="alert-acknowledge-btn"
                                            onClick={() => handleAcknowledge(alert._id)}
                                            disabled={acknowledgingId === alert._id}
                                        >
                                            <Check size={14} />
                                            {acknowledgingId === alert._id ? 'Acknowledging…' : 'Acknowledge'}
                                        </button>
                                    )}
                                </div>
                                <h4>{alert.title}</h4>
                                <div className="security-alert-meta">
                                    <span><Activity size={13} /> {alert.triggerAction}</span>
                                    <span><Clock3 size={13} /> {formatDate(alert.createdAt)}</span>
                                    <strong>Risk {alert.riskScore}/100</strong>
                                </div>
                                {Array.isArray(alert.reasons) && alert.reasons.length > 0 && (
                                    <ul className="anomaly-reasons alert-reasons">
                                        {alert.reasons.map((reason, index) => (
                                            <li key={`${alert._id}-${index}`}>{reason}</li>
                                        ))}
                                    </ul>
                                )}
                            </article>
                        ))}
                    </div>
                )}
            </section>
        </div>
    );
};

// ─── Main Dashboard ───────────────────────────────────────────────────────────

const Dashboard = () => {
    const { user, logout } = useContext(AuthContext);
    const [testMessage,      setTestMessage]      = useState('');
    const [selectedFile,     setSelectedFile]     = useState(null);
    const [uploading,        setUploading]        = useState(false);
    const [uploadError,      setUploadError]      = useState('');
    const [uploadSuccess,    setUploadSuccess]    = useState('');
    const [documents,        setDocuments]        = useState([]);
    const [loadingDocuments, setLoadingDocuments] = useState(true);
    const [documentsError,   setDocumentsError]   = useState('');
    const [anomalyRefreshTrigger, setAnomalyRefreshTrigger] = useState(0);
    const [tamperModal, setTamperModal] = useState(null);
    const [tamperModalError, setTamperModalError] = useState('');
    const [dismissingTamperModal, setDismissingTamperModal] = useState(false);
    const fileInputRef = useRef(null);
    const anomalyRefreshTimer = useRef(null);
    const tamperModalDismissRef = useRef(null);

    const refreshAnomalyPanels = useCallback(() => {
        setAnomalyRefreshTrigger((current) => current + 1);
        if (anomalyRefreshTimer.current) window.clearTimeout(anomalyRefreshTimer.current);
        anomalyRefreshTimer.current = window.setTimeout(() => {
            anomalyRefreshTimer.current = null;
            setAnomalyRefreshTrigger((current) => current + 1);
        }, 3500);
    }, []);

    useEffect(() => () => {
        if (anomalyRefreshTimer.current) window.clearTimeout(anomalyRefreshTimer.current);
    }, []);

    const openTamperModal = useCallback((details) => {
        setTamperModalError('');
        setTamperModal({ ...details, emailNotification: details.emailNotification ?? null });
    }, []);

    const openHighRiskModal = useCallback((alert) => {
        openTamperModal({
            source: 'risk',
            alertId: alert._id ? String(alert._id) : null,
            alertStatus: alert.status || 'OPEN',
            documentId: alert.documentId ? String(alert.documentId) : null,
            documentName: alert.documentName || 'Recent account activity',
            triggerAction: alert.triggerAction || 'MANUAL_EVALUATION',
            reasons: Array.isArray(alert.reasons) ? alert.reasons : [],
            riskScore: alert.riskScore,
            detectedAt: alert.createdAt || new Date().toISOString(),
            emailNotification: {
                attempted: true,
                sent: typeof alert.emailNotified === 'boolean' ? alert.emailNotified : null,
                recipient: alert.emailRecipient || null,
                reason: alert.emailReason || null
            }
        });
    }, [openTamperModal]);

    useEffect(() => {
        if (tamperModal) tamperModalDismissRef.current?.focus();
    }, [tamperModal?.source, tamperModal?.detectedAt]);

    useEffect(() => {
        if (
            !tamperModal
            || (typeof tamperModal.emailNotification?.sent === 'boolean' && tamperModal.alertId)
        ) return undefined;

        let isActive = true;
        const checkEmailStatus = async () => {
            try {
                const { data } = await api.get('/anomaly/alerts');
                const recentAlerts = Array.isArray(data.alerts) ? data.alerts : [];
                const matchingAlert = recentAlerts.find((alert) => {
                    if (tamperModal.alertId) {
                        return String(alert._id) === tamperModal.alertId;
                    }
                    if (
                        alert.severity !== 'HIGH'
                        || alert.triggerAction !== tamperModal.triggerAction
                        || String(alert.documentId || '') !== String(tamperModal.documentId || '')
                    ) {
                        return false;
                    }
                    const alertTime = new Date(alert.createdAt).getTime();
                    const detectedTime = new Date(tamperModal.detectedAt).getTime();
                    return Number.isFinite(alertTime)
                        && Number.isFinite(detectedTime)
                        && Math.abs(alertTime - detectedTime) < 60_000;
                });

                if (isActive && matchingAlert) {
                    setTamperModal((current) => current && ({
                        ...current,
                        alertId: current.alertId || String(matchingAlert._id),
                        alertStatus: matchingAlert.status,
                        emailNotification: {
                            attempted: true,
                            sent: typeof matchingAlert.emailNotified === 'boolean'
                                ? matchingAlert.emailNotified
                                : current.emailNotification?.sent ?? null,
                            recipient: matchingAlert.emailRecipient
                                || current.emailNotification?.recipient
                                || null,
                            reason: matchingAlert.emailReason
                                || current.emailNotification?.reason
                                || null
                        }
                    }));
                }
            } catch (error) {
                if (isActive) {
                    setTamperModalError(getRequestErrorMessage(error, 'check email notification status'));
                }
            }
        };

        const pollTimer = window.setInterval(checkEmailStatus, 1500);
        const stopTimer = window.setTimeout(() => window.clearInterval(pollTimer), 20_000);
        checkEmailStatus();

        return () => {
            isActive = false;
            window.clearInterval(pollTimer);
            window.clearTimeout(stopTimer);
        };
    }, [
        tamperModal?.alertId,
        tamperModal?.documentId,
        tamperModal?.detectedAt,
        tamperModal?.emailNotification?.sent,
        tamperModal?.triggerAction
    ]);

    const handleDismissTamperModal = async () => {
        setTamperModalError('');
        if (tamperModal?.alertId && tamperModal.alertStatus === 'OPEN') {
            setDismissingTamperModal(true);
            try {
                await api.patch(`/anomaly/alerts/${tamperModal.alertId}/acknowledge`);
                refreshAnomalyPanels();
            } catch (error) {
                if (![404, 409].includes(error.response?.status)) {
                    setTamperModalError(getRequestErrorMessage(error, 'acknowledge this security alert'));
                    return;
                }
            } finally {
                setDismissingTamperModal(false);
            }
        }
        setTamperModal(null);
    };

    const loadDocuments = useCallback(async () => {
        setLoadingDocuments(true);
        setDocumentsError('');
        try { setDocuments(await fetchDocuments()); }
        catch (error) { setDocumentsError(getRequestErrorMessage(error, 'load your documents')); }
        finally { setLoadingDocuments(false); }
    }, []);

    useEffect(() => {
        let isActive = true;
        fetchDocuments()
            .then(docs  => { if (isActive) setDocuments(docs); })
            .catch(err  => { if (isActive) setDocumentsError(getRequestErrorMessage(err, 'load your documents')); })
            .finally(() => { if (isActive) setLoadingDocuments(false); });
        return () => { isActive = false; };
    }, []);

    const handleTestRoute = async () => {
        try { const { data } = await api.get('/auth/protected-test'); setTestMessage(data.message); }
        catch { setTestMessage('Failed to access protected route'); }
    };

    const handleFileChange = (event) => {
        const file = event.target.files?.[0];
        setUploadError(''); setUploadSuccess('');
        if (!file) { setSelectedFile(null); return; }
        const isPdf = file.name.toLowerCase().endsWith('.pdf') && (!file.type || file.type === 'application/pdf');
        if (!isPdf)         { setSelectedFile(null); setUploadError('Please choose a PDF file.'); event.target.value = ''; return; }
        if (file.size > MAX_FILE_SIZE) { setSelectedFile(null); setUploadError('The selected PDF is larger than the 10 MB limit.'); event.target.value = ''; return; }
        setSelectedFile(file);
    };

    const handleUpload = async () => {
        if (!selectedFile) { setUploadError('Please choose a PDF file before uploading.'); return; }
        setUploading(true); setUploadError(''); setUploadSuccess('');
        const formData = new FormData();
        formData.append('document', selectedFile);
        try {
            await api.post('/documents/upload', formData, { withCredentials: true });
            setSelectedFile(null);
            if (fileInputRef.current) fileInputRef.current.value = '';
            setUploadSuccess('Your PDF was uploaded and hashed successfully.');
            await loadDocuments();
        } catch (error) {
            setUploadError(getRequestErrorMessage(error, 'upload this PDF'));
        } finally {
            setUploading(false);
        }
    };

    return (
        <div className="dashboard-container">
            <header className="dashboard-header">
                <div className="header-brand">
                    <ShieldAlert size={32} className="brand-icon" />
                    <h1>AI-Based Digital Signature Fraud Detector</h1>
                </div>
                <div className="header-actions">
                    <button onClick={logout} className="logout-button"><LogOut size={18} /> Logout</button>
                </div>
            </header>

            <main className="dashboard-main">
                {/* User info */}
                <div className="dashboard-card">
                    <div className="card-header">
                        <h2>Welcome, {user?.name}</h2>
                        <span className={`role-badge ${user?.role === 'ADMIN' ? 'admin' : 'user'}`}>{user?.role}</span>
                    </div>
                    <div className="user-details">
                        <div className="detail-item"><MailIcon /><span>Email: {user?.email}</span></div>
                        <div className="detail-item"><User /><span>Authentication Status: Authenticated</span></div>
                    </div>
                    <div className="test-section">
                        <h3>Connection Test</h3>
                        <button onClick={handleTestRoute} className="test-button">Test Protected Route</button>
                        {testMessage && <p className="test-message">{testMessage}</p>}
                    </div>
                </div>

                {/* Upload (Phase 3) */}
                <div className="dashboard-card">
                    <section className="upload-section" aria-labelledby="upload-heading">
                        <h3 id="upload-heading">Secure Document Upload</h3>
                        <div className="file-input-wrapper">
                            <input ref={fileInputRef} id="document-file" type="file" accept="application/pdf"
                                onChange={handleFileChange} disabled={uploading} hidden />
                            <button type="button" className="test-button"
                                onClick={() => fileInputRef.current?.click()} disabled={uploading}>
                                Choose PDF
                            </button>
                            <div className="selected-file-info" aria-live="polite">
                                <p>Selected file: {selectedFile?.name || 'No file selected'}</p>
                                {selectedFile && <p>File size: {formatFileSize(selectedFile.size)}</p>}
                            </div>
                        </div>
                        <button type="button" className="upload-btn test-button" onClick={handleUpload} disabled={uploading}>
                            <Upload size={18} />{uploading ? 'Uploading…' : 'Upload Document'}
                        </button>
                        {uploadError   && <p className="status-message error"  role="alert">{uploadError}</p>}
                        {uploadSuccess && <p className="status-message success" role="status">{uploadSuccess}</p>}
                    </section>
                </div>

                {/* Uploaded Documents + Sign + Verify (Phases 3–6) */}
                <div className="dashboard-card">
                    <section className="upload-section" aria-labelledby="documents-heading">
                        <h3 id="documents-heading">Uploaded Documents</h3>
                        {documentsError && <p className="status-message error" role="alert">{documentsError}</p>}
                        {loadingDocuments ? (
                            <p>Loading your documents…</p>
                        ) : documents.length === 0 ? (
                            <div className="empty-state">
                                <FileText size={28} className="empty-icon" />
                                <p>No uploaded documents yet.</p>
                            </div>
                        ) : (
                            <div className="document-list">
                                {documents.map(doc => (
                                    <DocumentCard
                                        key={doc.id}
                                        document={doc}
                                        onActivityComplete={refreshAnomalyPanels}
                                    />
                                ))}
                            </div>
                        )}
                    </section>
                </div>

                {/* Tampering Detection (Phase 6) */}
                <div className="dashboard-card">
                    <TamperingDetection
                        documents={documents}
                        onActivityComplete={refreshAnomalyPanels}
                        onTamperDetected={openTamperModal}
                    />
                </div>

                {/* Signing History (Phase 7) */}
                <div className="dashboard-card">
                    <SigningHistory refreshTrigger={documents.length} />
                </div>

                {/* Audit Log (Phase 7) */}
                <div className="dashboard-card">
                    <AuditLogViewer />
                </div>

                {/* AI Anomaly Detection & Security Alerts (Phase 8) */}
                <div className="dashboard-card">
                    <AnomalyAndAlerts
                        refreshTrigger={anomalyRefreshTrigger}
                        onHighAlert={openHighRiskModal}
                    />
                </div>
            </main>

            {tamperModal && (
                <div className="tamper-modal-backdrop">
                    <section
                        className="tamper-modal"
                        role="alertdialog"
                        aria-modal="true"
                        aria-labelledby="tamper-modal-heading"
                        aria-describedby="tamper-modal-description"
                    >
                        <div className="tamper-modal-icon"><AlertTriangle size={30} /></div>
                        <p className="tamper-modal-eyebrow">Immediate security attention</p>
                        <h2 id="tamper-modal-heading">
                            {tamperModal.source === 'candidate'
                                ? 'Tampered PDF detected'
                                : 'High-risk anomaly detected'}
                        </h2>
                        <p id="tamper-modal-description" className="tamper-modal-description">
                            {tamperModal.source === 'candidate'
                                ? (tamperModal.hashMatch === false
                                    ? 'The candidate file SHA-256 does not match the signed document.'
                                    : tamperModal.reason || 'Candidate PDF verification reported tampering.')
                                : (tamperModal.reasons?.join(' ') || 'The latest AI assessment classified this activity as high risk.')}
                        </p>

                        <div className="tamper-modal-details">
                            <div>
                                <span>Document</span>
                                <strong>{tamperModal.documentName}</strong>
                            </div>
                            {tamperModal.candidateFileName && (
                                <div>
                                    <span>Candidate file</span>
                                    <strong>{tamperModal.candidateFileName}</strong>
                                </div>
                            )}
                            {tamperModal.expectedHash && (
                                <div>
                                    <span>Expected SHA-256</span>
                                    <code>{tamperModal.expectedHash}</code>
                                </div>
                            )}
                            {tamperModal.actualHash && (
                                <div>
                                    <span>Observed SHA-256</span>
                                    <code>{tamperModal.actualHash}</code>
                                </div>
                            )}
                            <div>
                                <span>Risk score</span>
                                <strong>{Number.isFinite(tamperModal.riskScore) ? `${tamperModal.riskScore}/100` : 'High'}</strong>
                            </div>
                            <div>
                                <span>Detected at</span>
                                <strong>{formatDate(tamperModal.detectedAt)}</strong>
                            </div>
                            <div>
                                <span>Email notification</span>
                                <strong className={`tamper-email-status ${tamperModal.emailNotification?.sent === true ? 'is-sent' : tamperModal.emailNotification?.sent === false ? 'is-failed' : 'is-pending'}`}>
                                    {tamperModal.emailNotification?.sent === true
                                        ? `Security alert email dispatched to ${tamperModal.emailNotification.recipient || user?.email || 'registered email'}`
                                        : tamperModal.emailNotification?.sent === false
                                            ? `Email alert not dispatched to ${tamperModal.emailNotification.recipient || user?.email || 'registered email'}: ${tamperModal.emailNotification.reason || 'SMTP is offline or not configured.'}`
                                            : `Checking email delivery to ${tamperModal.emailNotification?.recipient || user?.email || 'registered email'}…`}
                                </strong>
                            </div>
                        </div>

                        {tamperModalError && (
                            <p className="tamper-modal-error" role="alert">{tamperModalError}</p>
                        )}
                        <button
                            ref={tamperModalDismissRef}
                            type="button"
                            className="tamper-modal-dismiss"
                            onClick={handleDismissTamperModal}
                            disabled={dismissingTamperModal}
                        >
                            {dismissingTamperModal ? 'Acknowledging…' : 'Acknowledge & Dismiss'}
                        </button>
                    </section>
                </div>
            )}
        </div>
    );
};

const MailIcon = () => (
    <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24"
         fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"
         className="lucide lucide-mail">
        <rect width="20" height="16" x="2" y="4" rx="2"/>
        <path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>
    </svg>
);

export default Dashboard;
