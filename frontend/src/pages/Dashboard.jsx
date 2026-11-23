/**
 * Dashboard.jsx — Phases 2–5
 *
 * Phase 2: auth status, logout
 * Phase 3: PDF upload
 * Phase 4: SHA-256 hash display
 * Phase 5: Sign Document button + signing result display
 *
 * IMPORTANT: The RSA-PSS signature proves the CONTENT of the document at the
 * time of signing.  It does NOT prove identity beyond possession of the
 * private key, and does NOT detect key misuse (that is Phase 8 — AI).
 */

import React, { useCallback, useContext, useEffect, useRef, useState } from 'react';
import { AuthContext } from '../context/AuthContext';
import api from '../services/api';
import { FileText, LogOut, ShieldAlert, Upload, User } from 'lucide-react';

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

const formatUploadDate = (dateValue) => {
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

/**
 * HashRow — displays the SHA-256 content fingerprint with a Copy button.
 * NOTE: SHA-256 is a content fingerprint only.  It does NOT prove authorship.
 */
const HashRow = ({ hash }) => {
    const [copyStatus, setCopyStatus] = useState('idle');

    const handleCopy = async () => {
        if (!hash) return;
        try {
            await navigator.clipboard.writeText(hash);
            setCopyStatus('copied');
        } catch {
            setCopyStatus('error');
        } finally {
            setTimeout(() => setCopyStatus('idle'), 2000);
        }
    };

    if (!hash) {
        return (
            <span className="hash-row hash-unavailable">
                SHA-256: Hash unavailable — upload again to calculate it.
            </span>
        );
    }

    return (
        <span className="hash-row">
            <span className="hash-label">SHA-256:</span>
            <code className="hash-value" title={hash}>
                {hash.slice(0, 16)}…{hash.slice(-8)}
            </code>
            <button
                type="button"
                className="copy-hash-btn"
                onClick={handleCopy}
                aria-label="Copy full SHA-256 hash"
                title="Copy full hash to clipboard"
            >
                {copyStatus === 'copied' ? '✓ Copied' : copyStatus === 'error' ? '✗ Failed' : 'Copy'}
            </button>
        </span>
    );
};

/**
 * SignatureResult — displayed after a successful or already-signed document.
 * Shows all relevant signing metadata. NEVER shows the private key.
 */
const SignatureResult = ({ result }) => {
    const [showSig, setShowSig] = useState(false);
    const [copySig, setCopySig] = useState('idle');

    const handleCopySig = async () => {
        try {
            await navigator.clipboard.writeText(result.signatureB64);
            setCopySig('copied');
        } catch {
            setCopySig('error');
        } finally {
            setTimeout(() => setCopySig('idle'), 2000);
        }
    };

    return (
        <div className="signature-result">
            <p className="sig-success-msg">
                ✓ {result.alreadySigned
                    ? 'Document was previously signed.'
                    : 'Digital signature created successfully using RSA-PSS with SHA-256.'}
            </p>
            <table className="sig-table">
                <tbody>
                    <tr><td>Status</td><td><span className="sig-status-badge">{result.status}</span></td></tr>
                    <tr><td>Signature Algorithm</td><td>{result.signatureAlgorithm}</td></tr>
                    <tr><td>Hash Algorithm</td><td>{result.hashAlgorithm}</td></tr>
                    <tr><td>RSA Key Size</td><td>{result.rsaKeySize} bits</td></tr>
                    <tr><td>SHA-256 Hash</td><td><code className="hash-value" title={result.sha256Hash}>{result.sha256Hash?.slice(0, 16)}…{result.sha256Hash?.slice(-8)}</code></td></tr>
                    <tr><td>Signed At</td><td>{formatUploadDate(result.signedAt)}</td></tr>
                    <tr><td>Signature ID</td><td><code style={{fontSize:'0.7rem'}}>{result.signatureId}</code></td></tr>
                </tbody>
            </table>
            <div className="sig-raw-section">
                <button type="button" className="copy-hash-btn" onClick={() => setShowSig(v => !v)}>
                    {showSig ? 'Hide' : 'Show'} RSA Signature
                </button>
                {showSig && (
                    <>
                        <button type="button" className="copy-hash-btn" onClick={handleCopySig} style={{marginLeft:'0.5rem'}}>
                            {copySig === 'copied' ? '✓ Copied' : 'Copy Signature'}
                        </button>
                        <pre className="sig-raw">{result.signatureB64}</pre>
                    </>
                )}
            </div>
        </div>
    );
};

/**
 * DocumentCard — renders one uploaded document with upload metadata,
 * SHA-256 hash, and the Phase-5 Sign Document button + signing result.
 */
const DocumentCard = ({ document }) => {
    const [signing,       setSigning]       = useState(false);
    const [signError,     setSignError]     = useState('');
    const [signResult,    setSignResult]    = useState(null);

    const isSigned = document.status === 'SIGNED' || signResult !== null;

    const handleSign = async () => {
        setSignError('');
        setSigning(true);
        try {
            const { data } = await api.post(`/signing/${document.id}`, {}, { withCredentials: true });
            setSignResult(data.signature);
        } catch (err) {
            setSignError(getRequestErrorMessage(err, 'sign this document'));
        } finally {
            setSigning(false);
        }
    };

    return (
        <article className="document-item">
            <div className="doc-info">
                <span className="doc-name">{document.originalName}</span>
                <span className="doc-meta">
                    <span>
                        {document.mimeType === 'application/pdf' ? 'PDF' : document.mimeType || 'Unknown'}
                        {' • '}
                        {formatFileSize(document.fileSize)}
                    </span>
                    <span>Uploaded: {formatUploadDate(document.createdAt)}</span>
                </span>

                {/* SHA-256 fingerprint (Phase 4) */}
                <HashRow hash={document.sha256Hash} />

                {/* Signing result (shown after signing or if already signed) */}
                {signResult && <SignatureResult result={signResult} />}

                {/* Error message from signing attempt */}
                {signError && (
                    <p className="status-message error" role="alert" style={{marginTop:'0.5rem'}}>
                        {signError}
                    </p>
                )}
            </div>

            <div className="doc-actions-col">
                <span className={`doc-status status-${document.status?.toLowerCase()}`}>
                    {document.status || 'UPLOADED'}
                </span>

                {/* Phase 5: Sign Document button */}
                {!signResult && (
                    <button
                        type="button"
                        className={`sign-btn ${isSigned ? 'sign-btn--signed' : ''}`}
                        onClick={handleSign}
                        disabled={signing || isSigned}
                        title={isSigned ? 'This document has already been signed' : 'Sign with your RSA private key'}
                    >
                        {signing
                            ? 'Signing…'
                            : isSigned
                            ? '✓ Signed'
                            : 'Sign Document'}
                    </button>
                )}
            </div>
        </article>
    );
};

// ─── Main Dashboard component ─────────────────────────────────────────────────

const Dashboard = () => {
    const { user, logout } = useContext(AuthContext);

    // Phase 2 — connection test
    const [testMessage, setTestMessage] = useState('');

    // Phase 3 — upload
    const [selectedFile,     setSelectedFile]     = useState(null);
    const [uploading,        setUploading]         = useState(false);
    const [uploadError,      setUploadError]       = useState('');
    const [uploadSuccess,    setUploadSuccess]     = useState('');

    // Document list
    const [documents,        setDocuments]         = useState([]);
    const [loadingDocuments, setLoadingDocuments]  = useState(true);
    const [documentsError,   setDocumentsError]    = useState('');

    const fileInputRef = useRef(null);

    const loadDocuments = useCallback(async () => {
        setLoadingDocuments(true);
        setDocumentsError('');
        try {
            setDocuments(await fetchDocuments());
        } catch (error) {
            setDocumentsError(getRequestErrorMessage(error, 'load your documents'));
        } finally {
            setLoadingDocuments(false);
        }
    }, []);

    useEffect(() => {
        let isActive = true;
        fetchDocuments()
            .then((docs)  => { if (isActive) setDocuments(docs); })
            .catch((err)  => { if (isActive) setDocumentsError(getRequestErrorMessage(err, 'load your documents')); })
            .finally(()   => { if (isActive) setLoadingDocuments(false); });
        return () => { isActive = false; };
    }, []);

    const handleTestRoute = async () => {
        try {
            const { data } = await api.get('/auth/protected-test');
            setTestMessage(data.message);
        } catch {
            setTestMessage('Failed to access protected route');
        }
    };

    const handleFileChange = (event) => {
        const file = event.target.files?.[0];
        setUploadError('');
        setUploadSuccess('');
        if (!file) { setSelectedFile(null); return; }

        const isPdf = file.name.toLowerCase().endsWith('.pdf')
            && (!file.type || file.type === 'application/pdf');
        if (!isPdf) {
            setSelectedFile(null);
            setUploadError('Please choose a PDF file.');
            event.target.value = '';
            return;
        }
        if (file.size > MAX_FILE_SIZE) {
            setSelectedFile(null);
            setUploadError('The selected PDF is larger than the 10 MB limit.');
            event.target.value = '';
            return;
        }
        setSelectedFile(file);
    };

    const handleUpload = async () => {
        if (!selectedFile) {
            setUploadError('Please choose a PDF file before uploading.');
            return;
        }
        setUploading(true);
        setUploadError('');
        setUploadSuccess('');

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

    // ─── Render ───────────────────────────────────────────────────────────────

    return (
        <div className="dashboard-container">
            <header className="dashboard-header">
                <div className="header-brand">
                    <ShieldAlert size={32} className="brand-icon" />
                    <h1>AI-Based Digital Signature Fraud Detector</h1>
                </div>
                <div className="header-actions">
                    <button onClick={logout} className="logout-button">
                        <LogOut size={18} />
                        Logout
                    </button>
                </div>
            </header>

            <main className="dashboard-main">
                {/* ── User info card ── */}
                <div className="dashboard-card">
                    <div className="card-header">
                        <h2>Welcome, {user?.name}</h2>
                        <span className={`role-badge ${user?.role === 'ADMIN' ? 'admin' : 'user'}`}>
                            {user?.role}
                        </span>
                    </div>
                    <div className="user-details">
                        <div className="detail-item">
                            <MailIcon />
                            <span>Email: {user?.email}</span>
                        </div>
                        <div className="detail-item">
                            <User />
                            <span>Authentication Status: Authenticated</span>
                        </div>
                    </div>
                    <div className="test-section">
                        <h3>Connection Test</h3>
                        <button onClick={handleTestRoute} className="test-button">Test Protected Route</button>
                        {testMessage && <p className="test-message">{testMessage}</p>}
                    </div>
                </div>

                {/* ── Secure Document Upload (Phase 3) ── */}
                <div className="dashboard-card">
                    <section className="upload-section" aria-labelledby="upload-heading">
                        <h3 id="upload-heading">Secure Document Upload</h3>
                        <div className="file-input-wrapper">
                            <input
                                ref={fileInputRef}
                                id="document-file"
                                type="file"
                                accept="application/pdf"
                                onChange={handleFileChange}
                                disabled={uploading}
                                hidden
                            />
                            <button
                                type="button"
                                className="test-button"
                                onClick={() => fileInputRef.current?.click()}
                                disabled={uploading}
                            >
                                Choose PDF
                            </button>
                            <div className="selected-file-info" aria-live="polite">
                                <p>Selected file: {selectedFile?.name || 'No file selected'}</p>
                                {selectedFile && <p>File size: {formatFileSize(selectedFile.size)}</p>}
                            </div>
                        </div>
                        <button
                            type="button"
                            className="upload-btn test-button"
                            onClick={handleUpload}
                            disabled={uploading}
                        >
                            <Upload size={18} />
                            {uploading ? 'Uploading…' : 'Upload Document'}
                        </button>
                        {uploadError   && <p className="status-message error"   role="alert">{uploadError}</p>}
                        {uploadSuccess && <p className="status-message success"  role="status">{uploadSuccess}</p>}
                    </section>
                </div>

                {/* ── Uploaded Documents + Sign (Phases 3–5) ── */}
                <div className="dashboard-card">
                    <section className="upload-section" aria-labelledby="documents-heading">
                        <h3 id="documents-heading">Uploaded Documents</h3>
                        {documentsError && (
                            <p className="status-message error" role="alert">{documentsError}</p>
                        )}
                        {loadingDocuments ? (
                            <p>Loading your documents…</p>
                        ) : documents.length === 0 ? (
                            <div className="empty-state">
                                <FileText size={28} className="empty-icon" />
                                <p>No uploaded documents yet.</p>
                            </div>
                        ) : (
                            <div className="document-list">
                                {documents.map((doc) => (
                                    <DocumentCard key={doc.id} document={doc} />
                                ))}
                            </div>
                        )}
                    </section>
                </div>
            </main>
        </div>
    );
};

// ─── Inline SVG ───────────────────────────────────────────────────────────────

const MailIcon = () => (
    <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24"
         fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"
         className="lucide lucide-mail">
        <rect width="20" height="16" x="2" y="4" rx="2"/>
        <path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>
    </svg>
);

export default Dashboard;
