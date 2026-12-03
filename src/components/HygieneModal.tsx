import { formatBytes, type HygieneScanPayload } from "../types";

interface HygieneModalProps {
  open: boolean;
  hygieneDir: string;
  hygieneScan: HygieneScanPayload | null;
  hygieneBusy: boolean;
  hygieneMsg: string;
  hygieneError: string;
  onClose: () => void;
  onSelectDir: () => void;
  onRescan: () => void;
  onClean: () => void;
}

export function HygieneModal({
  open,
  hygieneDir,
  hygieneScan,
  hygieneBusy,
  hygieneMsg,
  hygieneError,
  onClose,
  onSelectDir,
  onRescan,
  onClean,
}: HygieneModalProps) {
  if (!open) return null;

  return (
    <div
      className="modal-backdrop"
      onClick={() => {
        if (!hygieneBusy) onClose();
      }}
    >
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <h3>Workspace Hygiene</h3>
            <p>
              Scan for orphaned <code>.ombracrux-*.partial</code> files,{" "}
              <code>.ombracrx-restore-*.tmp</code> staging folders, or stale{" "}
              <code>.ombracrux-hygiene.lock</code> files left behind by sudden power loss or
              crashes.
            </p>
          </div>
          <button
            type="button"
            className="modal-close"
            onClick={onClose}
            disabled={hygieneBusy}
            aria-label="Close Hygiene modal"
          >
            ×
          </button>
        </div>

        <div className="input-group">
          <label>Folder to Inspect</label>
          <div className="file-picker">
            <input
              type="text"
              readOnly
              value={hygieneDir}
              placeholder="Choose an output or destination folder to scan..."
            />
            <button type="button" onClick={onSelectDir} disabled={hygieneBusy}>
              Browse
            </button>
          </div>
        </div>

        {hygieneError && <div className="inline-error">{hygieneError}</div>}
        {hygieneMsg && <div className="hygiene-success">{hygieneMsg}</div>}

        {hygieneScan && (
          <div className="hygiene-results">
            {hygieneScan.active_operation && (
              <div className="preflight-warning">
                Directory in use: another Ombracrux split or restore process currently holds the
                coordination lock. Cleanup is disabled until that operation finishes.
              </div>
            )}

            <div className="hygiene-summary">
              <span>
                Found <strong>{hygieneScan.artifacts.length}</strong>{" "}
                {hygieneScan.active_operation ? "temporary" : "orphaned"} artifact
                {hygieneScan.artifacts.length === 1 ? "" : "s"}
              </span>
              <span>Reclaimable: {formatBytes(hygieneScan.total_bytes)}</span>
            </div>

            {hygieneScan.artifacts.length > 0 ? (
              <ul className="hygiene-list">
                {hygieneScan.artifacts.map((item) => (
                  <li key={item.name}>
                    <div className="hygiene-item-info">
                      <span className="hygiene-item-name">{item.name}</span>
                      <span className="hygiene-item-kind">
                        {item.kind === "partial_share"
                          ? "Partial Share File"
                          : item.kind === "hygiene_lock"
                            ? "Stale Hygiene Lock File"
                            : "Restore Staging Folder"}
                      </span>
                    </div>
                    <span className="hygiene-item-size">{formatBytes(item.size_bytes)}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <div className="hygiene-clean-state">
                Folder is clean. No orphaned Ombracrux temporary artifacts detected.
              </div>
            )}
          </div>
        )}

        <div className="field-hint">
          Safe scope: Never touches completed <code>.ombracrx</code> shares, recovery manifests,
          active locked runs, or user files, and skips symbolic links. Uses standard OS unlinking
          (does not guarantee physical flash block erasure).
        </div>

        <div className="modal-actions">
          <button
            type="button"
            className="secondary-btn"
            onClick={onRescan}
            disabled={hygieneBusy || !hygieneDir}
          >
            Rescan
          </button>
          <button
            type="button"
            className="primary-btn"
            onClick={handleCleanOrEmpty(onClean)}
            disabled={
              hygieneBusy ||
              !hygieneScan ||
              hygieneScan.active_operation ||
              hygieneScan.artifacts.length === 0
            }
          >
            {hygieneBusy ? "Cleaning..." : "Clean Orphaned Artifacts"}
          </button>
        </div>
      </div>
    </div>
  );
}

function handleCleanOrEmpty(onClean: () => void) {
  return onClean;
}