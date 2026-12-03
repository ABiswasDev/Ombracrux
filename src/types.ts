export type CipherSuiteCode =
  | "xchacha20-poly1305"
  | "aes-256-gcm-siv"
  | "cascaded-xchacha20-aes256-gcm-siv";

export type ActiveOp = "split" | "verify" | "restore" | null;

export interface CipherSuiteMeta {
  code: CipherSuiteCode;
  label: string;
  shortHint: string;
  headerBytes: number;
  chunkFramingOverhead: number;
}

export const CIPHER_SUITES: Record<CipherSuiteCode, CipherSuiteMeta> = {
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

export const CIPHER_OPTIONS: CipherSuiteMeta[] = [
  CIPHER_SUITES["xchacha20-poly1305"],
  CIPHER_SUITES["aes-256-gcm-siv"],
  CIPHER_SUITES["cascaded-xchacha20-aes256-gcm-siv"],
];

export interface PreflightPayload {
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

export interface ShareInspectionPayload {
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

export interface HygieneArtifact {
  name: string;
  kind: "partial_share" | "restore_staging" | string;
  size_bytes: number;
}

export interface HygieneScanPayload {
  target_dir: string;
  artifacts: HygieneArtifact[];
  total_bytes: number;
  active_operation: boolean;
}

export interface HygieneCleanPayload {
  removed_count: number;
  reclaimed_bytes: number;
  skipped_count: number;
  active_operation: boolean;
}

export const STREAM_CHUNK_SIZE = 1024 * 1024;

export function computeShareBytes(totalTarBytes: number, suite: CipherSuiteCode): number {
  const meta = CIPHER_SUITES[suite];
  const dataChunks = Math.max(1, Math.ceil(totalTarBytes / STREAM_CHUNK_SIZE));
  const framingBytes = (dataChunks + 1) * meta.chunkFramingOverhead;
  return meta.headerBytes + totalTarBytes + framingBytes;
}

export function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const index = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    units.length - 1
  );
  const value = bytes / Math.pow(1024, index);
  return `${value >= 100 || index === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[index]}`;
}

export function formatOperationError(err: unknown): string {
  const msg = String(err);
  if (msg.toLowerCase().includes("cancelled by user")) {
    return "Cancelled: Operation stopped and temporary files were cleaned up.";
  }
  return `Error: ${msg}`;
}