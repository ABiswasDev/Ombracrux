import { formatBytes, type ShareInspectionPayload } from "../types";

interface RestoreTabProps {
  sharePaths: string[];
  restoreOutputDir: string;
  shareInspection: ShareInspectionPayload | null;
  shareInspectError: string;
  isProcessing: boolean;
  onSelectShares: () => void;
  onSelectOutputDir: () => void;
}

export function RestoreTab({
  sharePaths,
  restoreOutputDir,
  shareInspection,
  shareInspectError,
  isProcessing,
  onSelectShares,
  onSelectOutputDir,
}: RestoreTabProps) {
  return (
    <>
      {/* Left Card (Restore): Input Shares & Destination */}
      <section className="card">
        <div className="card-header">
          <h2>Recovery Input &amp; Destination</h2>
          <p>Select compatible vault shares and where to unpack recovered files</p>
        </div>

        <div className="input-group">
          <label>Encrypted Share Files (.OMBRACRX)</label>
          <button
            type="button"
            className="picker-action-btn"
            onClick={onSelectShares}
            disabled={isProcessing}
          >
            Select Threshold Share Files
          </button>
          <input
            type="text"
            readOnly
            value={
              sharePaths.length > 0
                ? `${sharePaths.length} share file${sharePaths.length === 1 ? "" : "s"} selected`
                : ""
            }
            placeholder="Hold Ctrl or Shift to select at least T shares..."
            className="path-display"
          />
        </div>

        <div className="input-group">
          <label>Output Folder (Required for Unpack Only)</label>
          <button
            type="button"
            className="picker-action-btn"
            onClick={onSelectOutputDir}
            disabled={isProcessing}
          >
            Select Destination Folder for Recovery
          </button>
          <input
            type="text"
            readOnly
            value={restoreOutputDir}
            placeholder="Optional if only running Dry-Run Verification..."
            className="path-display"
          />
        </div>

        <div className="info-callout">
          <strong>Automatic Payload Failover:</strong> Select extra shares when available. If one
          share has disk corruption, Ombracrux cleans its staging folder and retries the next intact
          share automatically.
        </div>
      </section>

      {/* Right Card (Restore): Share Set Inspection */}
      <section className="card">
        <div className="card-header">
          <h2>Share Set Inspection</h2>
          <p>Authenticated header compatibility, cipher profile, and audit scope</p>
        </div>

        {shareInspection ? (
          <div className={`inspect-panel ${!shareInspection.meets_threshold ? "warn-border" : ""}`}>
            <div className="inspect-top">
              <span className="inspect-badge-cipher">{shareInspection.cipher_suite_name}</span>
              <span className="preflight-badge">
                Shares: #{shareInspection.share_indices.join(", #")}
              </span>
            </div>

            <div className="inspect-grid">
              <div className="preflight-item">
                <span className="preflight-label">Selected</span>
                <span className="preflight-value">{shareInspection.selected_count}</span>
              </div>
              <div className="preflight-item">
                <span className="preflight-label">Required (T of N)</span>
                <span className="preflight-value">
                  {shareInspection.threshold} of {shareInspection.total_shares}
                </span>
              </div>
              <div className="preflight-item">
                <span className="preflight-label">Per-share size</span>
                <span className="preflight-value">
                  {formatBytes(shareInspection.single_share_bytes)}
                </span>
              </div>
              <div className="preflight-item">
                <span className="preflight-label">Full verify read</span>
                <span className="preflight-value">
                  {formatBytes(shareInspection.total_verify_read_bytes)}
                </span>
              </div>
            </div>

            {!shareInspection.meets_threshold && (
              <div className="preflight-warning">
                Insufficient shares: selected {shareInspection.selected_count}, but at least{" "}
                {shareInspection.threshold} are required to reconstruct the master key.
              </div>
            )}

            <div className="field-hint">
              Dry-run verification authenticates all {shareInspection.selected_count} selected share
              streams in memory using parallel AEAD decryption with zero disk writes.
            </div>
          </div>
        ) : shareInspectError ? (
          <div className="inline-error">Share Set Error: {shareInspectError}</div>
        ) : (
          <div className="storage-placeholder">
            Select your <code>.ombracrx</code> shares on the left to inspect bundle compatibility,
            detected cipher suite, and threshold readiness.
          </div>
        )}
      </section>
    </>
  );
}