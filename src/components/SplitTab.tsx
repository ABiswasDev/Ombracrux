import { useEffect, useRef, useState } from "react";
import {
  CIPHER_OPTIONS,
  CIPHER_SUITES,
  formatBytes,
  type CipherSuiteCode,
  type PreflightPayload,
} from "../types";

interface SplitTabProps {
  inputDir: string;
  outputDir: string;
  vaultName: string;
  onVaultNameChange: (value: string) => void;
  threshold: number;
  onThresholdChange: (value: number) => void;
  totalShares: number;
  onTotalSharesChange: (value: number) => void;
  cipherSuite: CipherSuiteCode;
  onCipherSuiteChange: (suite: CipherSuiteCode) => void;
  exportManifest: boolean;
  onExportManifestChange: (checked: boolean) => void;
  preflight: PreflightPayload | null;
  preflightError: string;
  isProcessing: boolean;
  onSelectInputDir: () => void;
  onSelectOutputDir: () => void;
}

export function SplitTab({
  inputDir,
  outputDir,
  vaultName,
  onVaultNameChange,
  threshold,
  onThresholdChange,
  totalShares,
  onTotalSharesChange,
  cipherSuite,
  onCipherSuiteChange,
  exportManifest,
  onExportManifestChange,
  preflight,
  preflightError,
  isProcessing,
  onSelectInputDir,
  onSelectOutputDir,
}: SplitTabProps) {
  const [cipherMenuOpen, setCipherMenuOpen] = useState(false);
  const cipherDropdownRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (isProcessing) {
      setCipherMenuOpen(false);
    }
  }, [isProcessing]);

  // Close custom cipher dropdown on outside click or Escape key.
  useEffect(() => {
    if (!cipherMenuOpen) return;

    const handleOutsideClick = (event: MouseEvent) => {
      if (
        cipherDropdownRef.current &&
        !cipherDropdownRef.current.contains(event.target as Node)
      ) {
        setCipherMenuOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setCipherMenuOpen(false);
      }
    };

    document.addEventListener("mousedown", handleOutsideClick);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handleOutsideClick);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [cipherMenuOpen]);

  const canLoseShares = Math.max(0, totalShares - threshold);

  return (
    <>
      {/* Left Card: Vault Workflow */}
      <section className="card">
        <div className="card-header">
          <h2>Vault Workflow</h2>
          <p>Source directory selection and encrypted share routing</p>
        </div>

        <div className="input-group">
          <label>Source Location</label>
          <button
            type="button"
            className="picker-action-btn"
            onClick={onSelectInputDir}
            disabled={isProcessing}
          >
            Select Input Folder to Split
          </button>
          <input
            type="text"
            readOnly
            value={inputDir}
            placeholder="No source folder selected..."
            className="path-display"
          />
        </div>

        <div className="input-group">
          <label>Share Output Destination (.OMBRACRX)</label>
          <button
            type="button"
            className="picker-action-btn"
            onClick={onSelectOutputDir}
            disabled={isProcessing}
          >
            Select Output Folder for Shares
          </button>
          <input
            type="text"
            readOnly
            value={outputDir}
            placeholder="No output folder selected..."
            className="path-display"
          />
        </div>

        {preflight ? (
          <div className={`storage-banner ${preflight.insufficient_space ? "warn" : "ok"}`}>
            <div className="storage-banner-top">
              <span className="storage-banner-title">
                {preflight.insufficient_space
                  ? "Insufficient Destination Space"
                  : "Preflight Verified"}
              </span>
              <span className="storage-banner-meta">
                {preflight.files_scanned.toLocaleString()} files • Source{" "}
                {formatBytes(preflight.source_bytes)}
              </span>
            </div>
            <div className="storage-banner-stats">
              <span>
                Per Share: <strong>~{formatBytes(preflight.estimated_share_bytes)}</strong>
              </span>
              <span>
                Total ({preflight.shares_to_create}x):{" "}
                <strong>~{formatBytes(preflight.estimated_total_output_bytes)}</strong>
              </span>
              {preflight.available_output_bytes !== null && (
                <span>
                  Available: <strong>{formatBytes(preflight.available_output_bytes)}</strong>
                </span>
              )}
            </div>
          </div>
        ) : preflightError ? (
          <div className="inline-error">Preflight Error: {preflightError}</div>
        ) : (
          <div className="storage-placeholder">
            Select a source folder to run the byte-exact preflight storage estimator.
          </div>
        )}
      </section>

      {/* Right Card: Threshold & Security Configuration */}
      <section className="card">
        <div className="card-header">
          <h2>Security Configuration</h2>
          <p>Passwordless Shamir threshold and payload cipher selection</p>
        </div>

        <div className="input-group">
          <label>Vault Name</label>
          <input
            type="text"
            value={vaultName}
            onChange={(e) => onVaultNameChange(e.target.value.replace(/[^a-zA-Z0-9_-]/g, ""))}
            disabled={isProcessing}
            placeholder="Ombracrux_Vault"
          />
        </div>

        <div className="input-group" ref={cipherDropdownRef}>
          <label>Cipher Algorithm (Wire Format v5)</label>
          <div className="cipher-select-wrapper">
            <button
              type="button"
              className={`cipher-select-trigger ${cipherMenuOpen ? "open" : ""}`}
              onClick={() => setCipherMenuOpen((prev) => !prev)}
              disabled={isProcessing}
              aria-haspopup="listbox"
              aria-expanded={cipherMenuOpen}
            >
              <span className="cipher-select-text">{CIPHER_SUITES[cipherSuite].label}</span>
              <svg
                className={`cipher-chevron ${cipherMenuOpen ? "rotated" : ""}`}
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.2"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <polyline points="6 9 12 15 18 9" />
              </svg>
            </button>

            {cipherMenuOpen && (
              <div className="cipher-select-menu" role="listbox">
                {CIPHER_OPTIONS.map((opt) => {
                  const isSelected = opt.code === cipherSuite;
                  return (
                    <button
                      type="button"
                      key={opt.code}
                      role="option"
                      aria-selected={isSelected}
                      className={`cipher-option ${isSelected ? "selected" : ""}`}
                      onClick={() => {
                        onCipherSuiteChange(opt.code);
                        setCipherMenuOpen(false);
                      }}
                    >
                      <div className="cipher-option-main">
                        <span className="cipher-option-title">{opt.label}</span>
                        <span className="cipher-option-desc">{opt.shortHint}</span>
                      </div>
                      {isSelected && <span className="cipher-option-check">✓</span>}
                    </button>
                  );
                })}
              </div>
            )}
          </div>
          <span className="field-hint">{CIPHER_SUITES[cipherSuite].shortHint}</span>
        </div>

        <div className="row">
          <div className="input-group">
            <label>Total Shares (N)</label>
            <input
              type="number"
              min="2"
              max="255"
              value={totalShares}
              onChange={(e) => onTotalSharesChange(Number(e.target.value))}
              disabled={isProcessing}
            />
          </div>
          <div className="input-group">
            <label>Threshold (T)</label>
            <input
              type="number"
              min="1"
              max={totalShares}
              value={threshold}
              onChange={(e) => onThresholdChange(Number(e.target.value))}
              disabled={isProcessing}
            />
          </div>
        </div>

        <div className={`threshold-summary ${threshold === 1 ? "warn" : ""}`}>
          {threshold === 1 ? (
            <span>
              Warning: Threshold = 1 offers redundancy only; any single share can unlock the vault.
            </span>
          ) : (
            <span>
              Tolerance: Can lose up to <strong>{canLoseShares}</strong> share
              {canLoseShares === 1 ? "" : "s"} • Needs any <strong>{threshold}</strong> of{" "}
              <strong>{totalShares}</strong> to recover.
            </span>
          )}
        </div>

        <div className="kit-box">
          <label className="checkbox-label">
            <input
              type="checkbox"
              checked={exportManifest}
              onChange={(e) => onExportManifestChange(e.target.checked)}
              disabled={isProcessing}
            />
            <span>Export SHA-256 manifest (.json) &amp; printable recovery card (.html)</span>
          </label>
          <span className="field-hint">
            Framing: {CIPHER_SUITES[cipherSuite].chunkFramingOverhead} B/chunk • Zero passwords,
            zero cloud dependencies.
          </span>
        </div>
      </section>
    </>
  );
}