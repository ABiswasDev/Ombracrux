import type { ActiveOp } from "../types";

interface ActionDockProps {
  tab: "split" | "restore";
  activeOp: ActiveOp;
  isProcessing: boolean;
  isCancelling: boolean;
  progress: number;
  eta: number;
  processMsg: string;
  currentStatus: string;
  splitDisabled: boolean;
  restoreDisabled: boolean;
  onSplit: () => void;
  onVerify: () => void;
  onRestore: () => void;
  onCancel: () => void;
}

export function ActionDock({
  tab,
  activeOp,
  isProcessing,
  isCancelling,
  progress,
  eta,
  processMsg,
  currentStatus,
  splitDisabled,
  restoreDisabled,
  onSplit,
  onVerify,
  onRestore,
  onCancel,
}: ActionDockProps) {
  const isErrorStatus = currentStatus.startsWith("Error:");
  const isCancelledStatus = currentStatus.startsWith("Cancelled:");
  const hasSuccess = Boolean(currentStatus && !isErrorStatus && !isCancelledStatus);

  const stage1Active = isProcessing || hasSuccess;
  const stage2Active = (isProcessing && progress > 0) || hasSuccess;
  const stage3Active = hasSuccess || progress >= 100;

  const formatEta = (secs: number) => {
    if (isCancelling) return "Cancelling...";
    if (secs <= 0) return progress >= 100 ? "Completed!" : "Calculating...";
    return secs > 60
      ? `${Math.floor(secs / 60)}m ${Math.floor(secs % 60)}s remaining`
      : `${Math.floor(secs)}s remaining`;
  };

  return (
    <section className="action-dock">
      <div
        className={`dock-status ${
          isErrorStatus
            ? "error"
            : isCancelledStatus
              ? "cancelled"
              : hasSuccess
                ? "success"
                : processMsg
                  ? "active"
                  : ""
        }`}
      >
        {currentStatus ||
          processMsg ||
          (tab === "split"
            ? "Ready to split folder into passwordless threshold shares."
            : "Ready to verify share integrity in RAM or unpack recovered folder.")}
      </div>

      <div className="pipeline-steps">
        <span className={`step-pill ${stage1Active ? "done" : ""}`}>
          <span className="step-dot"></span>
          {tab === "split" ? "1. Preflight & Keys" : "1. Header & Key Auth"}
        </span>
        <span className={`step-connector ${stage2Active ? "done" : ""}`}></span>
        <span className={`step-pill ${stage2Active ? "done" : ""}`}>
          <span className="step-dot"></span>
          2. Parallel AEAD Stream
        </span>
        <span className={`step-connector ${stage3Active ? "done" : ""}`}></span>
        <span className={`step-pill ${stage3Active ? "done" : ""}`}>
          <span className="step-dot"></span>
          {tab === "split" ? "3. Staged Commit" : "3. Verified Output"}
        </span>
      </div>

      <div className="progress-area">
        <div className="progress-stats">
          <span>{progress.toFixed(0)}%</span>
          <span>
            {isProcessing
              ? formatEta(eta)
              : hasSuccess
                ? "Completed!"
                : isCancelledStatus
                  ? "Cancelled"
                  : "Idle"}
          </span>
        </div>
        <div className="progress-bar-container">
          <div className="progress-bar" style={{ width: `${progress}%` }}></div>
        </div>
      </div>

      {isProcessing ? (
        <div className="dock-active-row">
          <button type="button" className="primary-btn" disabled>
            {activeOp === "split"
              ? "Encrypting & Splitting Shares..."
              : activeOp === "verify"
                ? "Verifying Shares..."
                : "Recovering & Unpacking..."}
          </button>
          <button
            type="button"
            className="cancel-btn"
            onClick={onCancel}
            disabled={isCancelling}
          >
            {isCancelling ? "Cancelling..." : "Cancel"}
          </button>
        </div>
      ) : tab === "split" ? (
        <button
          type="button"
          className="primary-btn"
          onClick={onSplit}
          disabled={splitDisabled}
        >
          Create Secure Shares
        </button>
      ) : (
        <div className="dock-btn-row">
          <button
            type="button"
            className="secondary-btn"
            onClick={onVerify}
            disabled={restoreDisabled}
          >
            Verify Shares (Dry Run)
          </button>
          <button
            type="button"
            className="primary-btn"
            onClick={onRestore}
            disabled={restoreDisabled}
          >
            Recover &amp; Unpack
          </button>
        </div>
      )}
    </section>
  );
}