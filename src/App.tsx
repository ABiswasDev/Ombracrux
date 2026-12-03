import { useEffect, useMemo, useState, type Dispatch, type SetStateAction } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import { listen } from "@tauri-apps/api/event";
import "./App.css";
import {
  CIPHER_SUITES,
  computeShareBytes,
  formatBytes,
  formatOperationError,
  type ActiveOp,
  type CipherSuiteCode,
  type HygieneCleanPayload,
  type HygieneScanPayload,
  type PreflightPayload,
  type ShareInspectionPayload,
} from "./types";
import { SplitTab } from "./components/SplitTab";
import { RestoreTab } from "./components/RestoreTab";
import { ActionDock } from "./components/ActionDock";
import { HygieneModal } from "./components/HygieneModal";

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
  const [exportManifest, setExportManifest] = useState(true);
  const [splitStatus, setSplitStatus] = useState("");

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
    const unlistenRestore = listen<{ percent: number; eta_seconds: number }>(
      "restore-progress",
      (e) => {
        setProgress(e.payload.percent);
        setEta(e.payload.eta_seconds);
      }
    );
    const unlistenStatus = listen<string>("status-msg", (e) => {
      setProcessMsg(e.payload);
    });

    return () => {
      unlistenSplit.then((f) => f());
      unlistenRestore.then((f) => f());
      unlistenStatus.then((f) => f());
    };
  }, []);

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
    setHygieneOpen(true);
    setHygieneMsg("");
    setHygieneError("");
    const suggested =
      tab === "split" ? outputDir || restoreOutputDir : restoreOutputDir || outputDir;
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
    setProcessMsg("");
    setSplitStatus("");
    setRestoreStatus("");
    setProgress(0);
    setEta(0);
  };

  const handleSelectDir = async (setter: Dispatch<SetStateAction<string>>) => {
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
  const splitDisabled =
    Boolean(preflightError) ||
    Boolean(preflight?.insufficient_space) ||
    totalShares < 2 ||
    totalShares > 255 ||
    threshold < 1 ||
    threshold > totalShares;
  const restoreDisabled =
    sharePaths.length === 0 ||
    Boolean(shareInspectError) ||
    Boolean(shareInspection && !shareInspection.meets_threshold);

  return (
    <div className="app-shell">
      {/* Top Horizontal Header Bar */}
      <header className="topbar">
        <div className="brand-block">
          <h1>OMBRACRUX</h1>
          <div className="brand-subtitle">
            <span>SHAMIR THRESHOLD ARCHIVE ENGINE</span>
            <span className="dot">•</span>
            <span>V0.4.3</span>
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
          <SplitTab
            inputDir={inputDir}
            outputDir={outputDir}
            vaultName={vaultName}
            onVaultNameChange={setVaultName}
            threshold={threshold}
            onThresholdChange={setThreshold}
            totalShares={totalShares}
            onTotalSharesChange={setTotalShares}
            cipherSuite={cipherSuite}
            onCipherSuiteChange={setCipherSuite}
            exportManifest={exportManifest}
            onExportManifestChange={setExportManifest}
            preflight={preflight}
            preflightError={preflightError}
            isProcessing={isProcessing}
            onSelectInputDir={() => handleSelectDir(setInputDir)}
            onSelectOutputDir={() => handleSelectDir(setOutputDir)}
          />
        ) : (
          <RestoreTab
            sharePaths={sharePaths}
            restoreOutputDir={restoreOutputDir}
            shareInspection={shareInspection}
            shareInspectError={shareInspectError}
            isProcessing={isProcessing}
            onSelectShares={handleSelectShares}
            onSelectOutputDir={() => handleSelectDir(setRestoreOutputDir)}
          />
        )}
      </main>

      {/* Full-Width Bottom Execution Dock (Ombracrypt Style) */}
      <ActionDock
        tab={tab}
        activeOp={activeOp}
        isProcessing={isProcessing}
        isCancelling={isCancelling}
        progress={progress}
        eta={eta}
        processMsg={processMsg}
        currentStatus={currentStatus}
        splitDisabled={splitDisabled}
        restoreDisabled={restoreDisabled}
        onSplit={handleSplit}
        onVerify={handleVerify}
        onRestore={handleRestore}
        onCancel={handleCancel}
      />

      <footer className="app-footer">
        Copyright © 2026 Abhishek Biswas (Ombraveil) • Offline Passwordless Threshold Vault
      </footer>

      <HygieneModal
        open={hygieneOpen}
        hygieneDir={hygieneDir}
        hygieneScan={hygieneScan}
        hygieneBusy={hygieneBusy}
        hygieneMsg={hygieneMsg}
        hygieneError={hygieneError}
        onClose={() => setHygieneOpen(false)}
        onSelectDir={handleSelectHygieneDir}
        onRescan={() => hygieneDir && runHygieneScan(hygieneDir)}
        onClean={handleCleanHygiene}
      />
    </div>
  );
}

export default App;