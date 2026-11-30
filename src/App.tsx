import { useState, useEffect, useMemo, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import { listen } from "@tauri-apps/api/event";
import "./App.css";

type CipherSuiteCode =
  | "xchacha20-poly1305"
  | "aes-256-gcm-siv"
  | "cascaded-xchacha20-aes256-gcm-siv";

type ActiveOp = "split" | "verify" | "restore" | null;

interface CipherSuiteMeta {
  code: CipherSuiteCode;
  label: string;
  shortHint: string;
  headerBytes: number;
  chunkFramingOverhead: number;
}

const CIPHER_SUITES: Record<CipherSuiteCode, CipherSuiteMeta> = {
  "xchacha20-poly1305": {
    code: "xchacha20-poly1305",
    label: "XChaCha20-Poly1305 (256-bit, Default)",
    shortHint: "Constant-time software AEAD with 192-bit extended nonce.",
    headerBytes: 113,
    chunkFramingOverhead: 20,
  },
  "aes-256-gcm-siv": {
    code: "aes-256-gcm-siv",
    label: "AES-256-GCM-SIV (256-bit)",
    shortHint: "RFC 8452 hardware-accelerated AES with nonce-misuse resistance.",
    headerBytes: 113,
    chunkFramingOverhead: 20,
  },
  "cascaded-xchacha20-aes256-gcm-siv": {
    code: "cascaded-xchacha20-aes256-gcm-siv",
    label: "XChaCha20-Poly1305 (AES-256-GCM-SIV) [512-bit Cascaded]",
    shortHint: "Splits a 512-bit key across two independent 256-bit AEAD layers.",
    headerBytes: 145,
    chunkFramingOverhead: 36,
  },
};

const CIPHER_OPTIONS: CipherSuiteMeta[] = [
  CIPHER_SUITES["xchacha20-poly1305"],
  CIPHER_SUITES["aes-256-gcm-siv"],
  CIPHER_SUITES["cascaded-xchacha20-aes256-gcm-siv"],
];

interface PreflightPayload {
  files_scanned: number;
  dirs_scanned: number;
  source_bytes: number;
  total_tar_bytes: number;
  shares_to_create: number;
  cipher_suite: string;
  cipher_suite_name: string;
  estimated_share_bytes: number;
  estimated_total_output_bytes: number;
  available_output_bytes: number | null;
  insufficient_space: boolean;
}

interface ShareInspectionPayload {
  selected_count: number;
  threshold: number;
  total_shares: number;
  cipher_suite: string;
  cipher_suite_name: string;
  share_indices: number[];
  single_share_bytes: number;
  total_verify_read_bytes: number;
  meets_threshold: boolean;
}

interface HygieneArtifact {
  name: string;
  kind: "partial_share" | "restore_staging" | string;
  size_bytes: number;
}

interface HygieneScanPayload {
  target_dir: string;
  artifacts: HygieneArtifact[];
  total_bytes: number;
  active_operation: boolean;
}

interface HygieneCleanPayload {
  removed_count: number;
  reclaimed_bytes: number;
  skipped_count: number;
  active_operation: boolean;
}

const STREAM_CHUNK_SIZE = 1024 * 1024;

function computeShareBytes(totalTarBytes: number, suite: CipherSuiteCode): number {
  const meta = CIPHER_SUITES[suite];
  const dataChunks = Math.max(1, Math.ceil(totalTarBytes / STREAM_CHUNK_SIZE));
  const framingBytes = (dataChunks + 1) * meta.chunkFramingOverhead;
  return meta.headerBytes + totalTarBytes + framingBytes;
}

function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const index = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    units.length - 1
  );
  const value = bytes / Math.pow(1024, index);
  return `${value >= 100 || index === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[index]}`;
}

function formatOperationError(err: unknown): string {
  const msg = String(err);
  if (msg.toLowerCase().includes("cancelled by user")) {
    return "Cancelled: Operation stopped and temporary files were cleaned up.";
  }
  return `Error: ${msg}`;
}

function App() {
  const [tab, setTab] = useState<"split" | "restore">("split");

  // Shared Progress & Cancellation State
  const [progress, setProgress] = useState(0);
  const [eta, setEta] = useState(0);
  const [processMsg, setProcessMsg] = useState("");
  const [activeOp, setActiveOp] = useState<ActiveOp>(null);
  const [isCancelling, setIsCancelling] = useState(false);
  const isProcessing = activeOp !== null;

  // Split State
  const [inputDir, setInputDir] = useState("");
  const [vaultName, setVaultName] = useState("Ombracrux_Vault");
  const [outputDir, setOutputDir] = useState("");
  const [threshold, setThreshold] = useState(3);
  const [totalShares, setTotalShares] = useState(5);
  const [cipherSuite, setCipherSuite] = useState<CipherSuiteCode>("xchacha20-poly1305");
  const [cipherMenuOpen, setCipherMenuOpen] = useState(false);
  const [exportManifest, setExportManifest] = useState(true);
  const [splitStatus, setSplitStatus] = useState("");
  const cipherDropdownRef = useRef<HTMLDivElement | null>(null);

  // Preflight Preview State (scanned once per inputDir)
  const [baseScan, setBaseScan] = useState<PreflightPayload | null>(null);
  const [availableOutputBytes, setAvailableOutputBytes] = useState<number | null>(null);
  const [preflightError, setPreflightError] = useState("");

  // Restore & Verify State
  const [sharePaths, setSharePaths] = useState<string[]>([]);
  const [shareInspection, setShareInspection] = useState<ShareInspectionPayload | null>(null);
  const [shareInspectError, setShareInspectError] = useState("");
  const [restoreOutputDir, setRestoreOutputDir] = useState("");
  const [restoreStatus, setRestoreStatus] = useState("");

  // Hygiene Modal State
  const [hygieneOpen, setHygieneOpen] = useState(false);
  const [hygieneDir, setHygieneDir] = useState("");
  const [hygieneScan, setHygieneScan] = useState<HygieneScanPayload | null>(null);
  const [hygieneBusy, setHygieneBusy] = useState(false);
  const [hygieneMsg, setHygieneMsg] = useState("");
  const [hygieneError, setHygieneError] = useState("");

  useEffect(() => {
    const unlistenSplit = listen<{ percent: number; eta_seconds: number }>("split-progress", (e) => {
      setProgress(e.payload.percent);
      setEta(e.payload.eta_seconds);
    });
    const unlistenRestore = listen<{ percent: number; eta_seconds: number }>("restore-progress", (e) => {
      setProgress(e.payload.percent);
      setEta(e.payload.eta_seconds);
    });
    const unlistenStatus = listen<string>("status-msg", (e) => {
      setProcessMsg(e.payload);
    });

    return () => {
      unlistenSplit.then((f) => f());
      unlistenRestore.then((f) => f());
      unlistenStatus.then((f) => f());
    };
  }, []);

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

  // Scan the source directory ONLY when `inputDir` changes.
  useEffect(() => {
    if (!inputDir) {
      setBaseScan(null);
      setPreflightError("");
      return;
    }

    let cancelled = false;

    invoke<PreflightPayload>("preview_split", {
      inputDir,
      outputDir: outputDir || null,
      totalShares: 2,
      cipherSuite: "xchacha20-poly1305",
    })
      .then((report) => {
        if (!cancelled) {
          setBaseScan(report);
          if (outputDir) {
            setAvailableOutputBytes(report.available_output_bytes);
          }
          setPreflightError("");
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setBaseScan(null);
          setPreflightError(String(err));
        }
      });

    return () => {
      cancelled = true;
    };
  }, [inputDir]);

  // Query destination free space ONLY when `outputDir` changes (without re-scanning `inputDir`).
  useEffect(() => {
    if (!outputDir) {
      setAvailableOutputBytes(null);
      return;
    }

    let cancelled = false;

    invoke<number | null>("check_output_space", { outputDir })
      .then((avail) => {
        if (!cancelled) {
          setAvailableOutputBytes(avail);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setAvailableOutputBytes(null);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [outputDir]);

  // Inspect selected share headers when `sharePaths` changes in the Restore tab.
  useEffect(() => {
    if (sharePaths.length === 0) {
      setShareInspection(null);
      setShareInspectError("");
      return;
    }

    let cancelled = false;

    invoke<ShareInspectionPayload>("inspect_shares", { sharePaths })
      .then((info) => {
        if (!cancelled) {
          setShareInspection(info);
          setShareInspectError("");
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setShareInspection(null);
          setShareInspectError(String(err));
        }
      });

    return () => {
      cancelled = true;
    };
  }, [sharePaths]);

  // Recalculate share and total output arithmetic in O(1) memory.
  const preflight = useMemo<PreflightPayload | null>(() => {
    if (!baseScan || totalShares < 2 || totalShares > 255) {
      return null;
    }

    const estimatedShareBytes = computeShareBytes(baseScan.total_tar_bytes, cipherSuite);
    const estimatedTotalOutputBytes = estimatedShareBytes * totalShares;
    const insufficientSpace =
      availableOutputBytes !== null && estimatedTotalOutputBytes > availableOutputBytes;

    return {
      ...baseScan,
      shares_to_create: totalShares,
      cipher_suite: cipherSuite,
      cipher_suite_name: CIPHER_SUITES[cipherSuite].label,
      estimated_share_bytes: estimatedShareBytes,
      estimated_total_output_bytes: estimatedTotalOutputBytes,
      available_output_bytes: availableOutputBytes,
      insufficient_space: insufficientSpace,
    };
  }, [baseScan, totalShares, cipherSuite, availableOutputBytes]);

  const runHygieneScan = async (dir: string) => {
    if (!dir) return;
    setHygieneBusy(true);
    setHygieneError("");
    setHygieneMsg("");
    try {
      const scan = await invoke<HygieneScanPayload>("scan_hygiene", { targetDir: dir });
      setHygieneScan(scan);
    } catch (err) {
      setHygieneScan(null);
      setHygieneError(String(err));
    }
    setHygieneBusy(false);
  };

  const handleOpenHygiene = () => {
    if (isProcessing) return;
    setCipherMenuOpen(false);
    setHygieneOpen(true);
    setHygieneMsg("");
    setHygieneError("");
    const suggested = tab === "split" ? outputDir || restoreOutputDir : restoreOutputDir || outputDir;
    if (suggested && !hygieneDir) {
      setHygieneDir(suggested);
      runHygieneScan(suggested);
    } else if (hygieneDir) {
      runHygieneScan(hygieneDir);
    }
  };

  const handleSelectHygieneDir = async () => {
    const selected = await open({ directory: true });
    if (selected && typeof selected === "string") {
      setHygieneDir(selected);
      runHygieneScan(selected);
    }
  };

  const handleCleanHygiene = async () => {
    if (!hygieneDir) return;
    setHygieneBusy(true);
    setHygieneError("");
    setHygieneMsg("");
    try {
      const res = await invoke<HygieneCleanPayload>("clean_hygiene", { targetDir: hygieneDir });
      if (res.active_operation) {
        setHygieneError(
          `Skipped cleanup: an active Ombracrux split or restore operation is currently using this folder (${res.skipped_count} temporary artifact${res.skipped_count === 1 ? "" : "s"} left untouched).`
        );
      } else {
        setHygieneMsg(
          `Removed ${res.removed_count} orphaned artifact${res.removed_count === 1 ? "" : "s"} (${formatBytes(res.reclaimed_bytes)} reclaimed)${
            res.skipped_count > 0 ? `, skipped ${res.skipped_count}.` : "."
          }`
        );
      }
      const refreshed = await invoke<HygieneScanPayload>("scan_hygiene", { targetDir: hygieneDir });
      setHygieneScan(refreshed);
    } catch (err) {
      setHygieneError(String(err));
    }
    setHygieneBusy(false);
  };

  const handleTabChange = (nextTab: "split" | "restore") => {
    if (isProcessing) return;
    setTab(nextTab);
    setCipherMenuOpen(false);
    setProcessMsg("");
    setSplitStatus("");
    setRestoreStatus("");
    setProgress(0);
    setEta(0);
  };

  const handleSelectDir = async (setter: React.Dispatch<React.SetStateAction<string>>) => {
    const selected = await open({ directory: true });
    if (selected && typeof selected === "string") {
      setter(selected);
      setSplitStatus("");
      setRestoreStatus("");
    }
  };

  const handleSelectShares = async () => {
    const selected = await open({
      multiple: true,
      filters: [{ name: "Ombracrux Shares", extensions: ["ombracrx"] }],
    });
    if (selected && Array.isArray(selected)) {
      setSharePaths(selected);
      setRestoreStatus("");
    }
  };

  const startOperation = (op: ActiveOp) => {
    setCipherMenuOpen(false);
    setProgress(0);
    setEta(0);
    setProcessMsg("");
    setIsCancelling(false);
    setActiveOp(op);
  };

  const handleCancel = async () => {
    if (!isProcessing || isCancelling) return;
    setIsCancelling(true);
    setProcessMsg("Cancelling operation and cleaning up temporary files...");
    try {
      await invoke<boolean>("cancel_operation");
    } catch {
      // Worker may have already finished; state resets when invoke resolves.
    }
  };

  const formatEta = (secs: number) => {
    if (isCancelling) return "Cancelling...";
    if (secs <= 0) return progress >= 100 ? "Completed!" : "Calculating...";
    return secs > 60
      ? `${Math.floor(secs / 60)}m ${Math.floor(secs % 60)}s remaining`
      : `${Math.floor(secs)}s remaining`;
  };

  const handleSplit = async () => {
    if (!inputDir || !outputDir || !vaultName) {
      setProcessMsg("");
      setSplitStatus("Error: Please select an input folder, a vault name, and an output folder.");
      return;
    }
    startOperation("split");
    setSplitStatus("");
    try {
      const result = await invoke<string>("split_action", {
        inputDir,
        vaultName,
        outputDir,
        threshold,
        totalShares,
        cipherSuite,
        exportManifest,
      });
      setSplitStatus(result);
    } catch (err) {
      setProcessMsg("");
      setProgress(0);
      setSplitStatus(formatOperationError(err));
    }
    setIsCancelling(false);
    setActiveOp(null);
  };

  const handleVerify = async () => {
    if (sharePaths.length === 0) {
      setProcessMsg("");
      setRestoreStatus("Error: Please select share files to verify.");
      return;
    }
    startOperation("verify");
    setRestoreStatus("");
    try {
      const result = await invoke<string>("verify_action", { sharePaths });
      setRestoreStatus(result);
    } catch (err) {
      setProcessMsg("");
      setProgress(0);
      setRestoreStatus(formatOperationError(err));
    }
    setIsCancelling(false);
    setActiveOp(null);
  };

  const handleRestore = async () => {
    if (sharePaths.length === 0 || !restoreOutputDir) {
      setProcessMsg("");
      setRestoreStatus("Error: Please select share files and an output folder.");
      return;
    }
    startOperation("restore");
    setRestoreStatus("");
    try {
      const result = await invoke<string>("restore_action", {
        sharePaths,
        outputDir: restoreOutputDir,
      });
      setRestoreStatus(result);
    } catch (err) {
      setProcessMsg("");
      setProgress(0);
      setRestoreStatus(formatOperationError(err));
    }
    setIsCancelling(false);
    setActiveOp(null);
  };

  const currentStatus = tab === "split" ? splitStatus : restoreStatus;
  const isErrorStatus = currentStatus.startsWith("Error:");
  const isCancelledStatus = currentStatus.startsWith("Cancelled:");
  const hasSuccess = Boolean(currentStatus && !isErrorStatus && !isCancelledStatus);
  const canLoseShares = Math.max(0, totalShares - threshold);

  // Determine 3-stage pipeline progress indicators
  const stage1Active = isProcessing || hasSuccess;
  const stage2Active = (isProcessing && progress > 0) || hasSuccess;
  const stage3Active = hasSuccess || progress >= 100;

  return (
    <div className="app-shell">
      {/* Top Horizontal Header Bar */}
      <header className="topbar">
        <div className="brand-block">
          <h1>OMBRACRUX</h1>
          <div className="brand-subtitle">
            <span>SHAMIR THRESHOLD ARCHIVE ENGINE</span>
            <span className="dot">•</span>
            <span>V0.4.0</span>
          </div>
          <div className="brand-accent-line" aria-hidden="true">
            <span className="emblem-line"></span>
            <span className="emblem-diamond">◇</span>
            <span className="emblem-line"></span>
          </div>
        </div>

        <div className="topbar-controls">
          <button
            type="button"
            className="hygiene-btn"
            onClick={handleOpenHygiene}
            disabled={isProcessing}
            title="Scan and remove orphaned partial shares or restore staging folders"
          >
            <svg
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M3 6h18" />
              <path d="M8 6V4h8v2" />
              <path d="M19 6l-1 14H6L5 6" />
              <path d="M10 11v6" />
              <path d="M14 11v6" />
            </svg>
            <span>Hygiene</span>
          </button>

          <div className="tabs">
            <button
              type="button"
              className={tab === "split" ? "active" : ""}
              onClick={() => handleTabChange("split")}
              disabled={isProcessing}
            >
              Split
            </button>
            <button
              type="button"
              className={tab === "restore" ? "active" : ""}
              onClick={() => handleTabChange("restore")}
              disabled={isProcessing}
            >
              Restore
            </button>
          </div>
        </div>
      </header>

      {/* Main Two-Column Horizontal Workspace */}
      <main className="workspace-grid">
        {tab === "split" ? (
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
                  onClick={() => handleSelectDir(setInputDir)}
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
                  onClick={() => handleSelectDir(setOutputDir)}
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
                <div
                  className={`storage-banner ${preflight.insufficient_space ? "warn" : "ok"}`}
                >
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
                        Available:{" "}
                        <strong>{formatBytes(preflight.available_output_bytes)}</strong>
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
                  onChange={(e) => setVaultName(e.target.value.replace(/[^a-zA-Z0-9_-]/g, ""))}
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
                              setCipherSuite(opt.code);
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
                    onChange={(e) => setTotalShares(Number(e.target.value))}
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
                    onChange={(e) => setThreshold(Number(e.target.value))}
                    disabled={isProcessing}
                  />
                </div>
              </div>

              <div className={`threshold-summary ${threshold === 1 ? "warn" : ""}`}>
                {threshold === 1 ? (
                  <span>
                    Warning: Threshold = 1 offers redundancy only; any single share can unlock the
                    vault.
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
                    onChange={(e) => setExportManifest(e.target.checked)}
                    disabled={isProcessing}
                  />
                  <span>Export SHA-256 manifest (.json) &amp; printable recovery card (.html)</span>
                </label>
                <span className="field-hint">
                  Framing: {CIPHER_SUITES[cipherSuite].chunkFramingOverhead} B/chunk • Zero
                  passwords, zero cloud dependencies.
                </span>
              </div>
            </section>
          </>
        ) : (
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
                  onClick={handleSelectShares}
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
                  onClick={() => handleSelectDir(setRestoreOutputDir)}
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
                <strong>Automatic Payload Failover:</strong> Select extra shares when available. If
                one share has disk corruption, Ombracrux cleans its staging folder and retries the
                next intact share automatically.
              </div>
            </section>

            {/* Right Card (Restore): Share Set Inspection */}
            <section className="card">
              <div className="card-header">
                <h2>Share Set Inspection</h2>
                <p>Authenticated header compatibility, cipher profile, and audit scope</p>
              </div>

              {shareInspection ? (
                <div
                  className={`inspect-panel ${!shareInspection.meets_threshold ? "warn-border" : ""}`}
                >
                  <div className="inspect-top">
                    <span className="inspect-badge-cipher">
                      {shareInspection.cipher_suite_name}
                    </span>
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
                    Dry-run verification authenticates all {shareInspection.selected_count} selected
                    share streams in memory using parallel AEAD decryption with zero disk writes.
                  </div>
                </div>
              ) : shareInspectError ? (
                <div className="inline-error">Share Set Error: {shareInspectError}</div>
              ) : (
                <div className="storage-placeholder">
                  Select your <code>.ombracrx</code> shares on the left to inspect bundle
                  compatibility, detected cipher suite, and threshold readiness.
                </div>
              )}
            </section>
          </>
        )}
      </main>

      {/* Full-Width Bottom Execution Dock (Ombracrypt Style) */}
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
              onClick={handleCancel}
              disabled={isCancelling}
            >
              {isCancelling ? "Cancelling..." : "Cancel"}
            </button>
          </div>
        ) : tab === "split" ? (
          <button
            type="button"
            className="primary-btn"
            onClick={handleSplit}
            disabled={
              Boolean(preflightError) ||
              Boolean(preflight?.insufficient_space) ||
              totalShares < 2 ||
              totalShares > 255 ||
              threshold < 1 ||
              threshold > totalShares
            }
          >
            Create Secure Shares
          </button>
        ) : (
          <div className="dock-btn-row">
            <button
              type="button"
              className="secondary-btn"
              onClick={handleVerify}
              disabled={
                sharePaths.length === 0 ||
                Boolean(shareInspectError) ||
                Boolean(shareInspection && !shareInspection.meets_threshold)
              }
            >
              Verify Shares (Dry Run)
            </button>
            <button
              type="button"
              className="primary-btn"
              onClick={handleRestore}
              disabled={
                sharePaths.length === 0 ||
                Boolean(shareInspectError) ||
                Boolean(shareInspection && !shareInspection.meets_threshold)
              }
            >
              Recover &amp; Unpack
            </button>
          </div>
        )}
      </section>

      <footer className="app-footer">
        Copyright © 2026 Abhishek Biswas (Ombraveil) • Offline Passwordless Threshold Vault
      </footer>

      {/* Hygiene Modal */}
      {hygieneOpen && (
        <div
          className="modal-backdrop"
          onClick={() => {
            if (!hygieneBusy) setHygieneOpen(false);
          }}
        >
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <h3>Workspace Hygiene</h3>
                <p>
                  Scan for orphaned <code>.ombracrux-*.partial</code> files or{" "}
                  <code>.ombracrx-restore-*.tmp</code> staging folders left behind by sudden power
                  loss or crashes.
                </p>
              </div>
              <button
                type="button"
                className="modal-close"
                onClick={() => setHygieneOpen(false)}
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
                <button type="button" onClick={handleSelectHygieneDir} disabled={hygieneBusy}>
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
              active locked runs, or user files, and skips symbolic links. Uses standard OS
              unlinking (does not guarantee physical flash block erasure).
            </div>

            <div className="modal-actions">
              <button
                type="button"
                className="secondary-btn"
                onClick={() => hygieneDir && runHygieneScan(hygieneDir)}
                disabled={hygieneBusy || !hygieneDir}
              >
                Rescan
              </button>
              <button
                type="button"
                className="primary-btn"
                onClick={handleCleanHygiene}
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
      )}
    </div>
  );
}

export default App;