use std::collections::HashSet;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use tauri::{AppHandle, Emitter, State};

use ombracrux_core::format::{CipherSuite, ShareHeader};
use ombracrux_core::hygiene::{clean_hygiene_dir, scan_hygiene_dir};
use ombracrux_core::restore::{RestoreOutcome, restore_pipeline_classified_cancellable};
use ombracrux_core::shares::{Zeroizing, reconstruct_key};
use ombracrux_core::verify::verify_payload_stream_cancellable;

use crate::state::{
    CANCELLED_MESSAGE, IO_BUFFER_BYTES, OperationControl, ProgressPayload, ProgressReader,
};

#[derive(Clone, serde::Serialize)]
pub(crate) struct ShareInspectionPayload {
    selected_count: usize,
    threshold: u8,
    total_shares: u8,
    cipher_suite: String,
    cipher_suite_name: String,
    share_indices: Vec<u8>,
    single_share_bytes: u64,
    total_verify_read_bytes: u64,
    meets_threshold: bool,
}

#[derive(Clone, serde::Serialize)]
struct HygieneArtifact {
    name: String,
    kind: String,
    size_bytes: u64,
}

#[derive(Clone, serde::Serialize)]
pub(crate) struct HygieneScanPayload {
    target_dir: String,
    artifacts: Vec<HygieneArtifact>,
    total_bytes: u64,
    active_operation: bool,
}

#[derive(Clone, serde::Serialize)]
pub(crate) struct HygieneCleanPayload {
    removed_count: usize,
    reclaimed_bytes: u64,
    skipped_count: usize,
    active_operation: bool,
}

#[tauri::command]
pub(crate) async fn scan_hygiene(target_dir: String) -> Result<HygieneScanPayload, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let report = scan_hygiene_dir(Path::new(&target_dir)).map_err(|e| e.to_string())?;
        Ok(HygieneScanPayload {
            target_dir: report.target_dir.to_string_lossy().into_owned(),
            artifacts: report
                .artifacts
                .into_iter()
                .map(|item| HygieneArtifact {
                    name: item.name,
                    kind: item.kind.as_str().to_string(),
                    size_bytes: item.size_bytes,
                })
                .collect(),
            total_bytes: report.total_bytes,
            active_operation: report.active_operation,
        })
    })
    .await
    .map_err(|error| format!("Hygiene scan task failed: {error}"))?
}

#[tauri::command]
pub(crate) async fn clean_hygiene(target_dir: String) -> Result<HygieneCleanPayload, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let report = clean_hygiene_dir(Path::new(&target_dir)).map_err(|e| e.to_string())?;
        Ok(HygieneCleanPayload {
            removed_count: report.removed_count,
            reclaimed_bytes: report.reclaimed_bytes,
            skipped_count: report.skipped_count,
            active_operation: report.active_operation,
        })
    })
    .await
    .map_err(|error| format!("Hygiene cleanup task failed: {error}"))?
}

#[tauri::command]
pub(crate) async fn inspect_shares(
    share_paths: Vec<String>,
) -> Result<ShareInspectionPayload, String> {
    if share_paths.is_empty() {
        return Err("No shares selected.".to_string());
    }

    tauri::async_runtime::spawn_blocking(move || {
        let mut bundle_id = [0u8; 16];
        let mut base_nonce_prefix = [0u8; 16];
        let mut cipher_suite = CipherSuite::default();
        let mut threshold = 0u8;
        let mut total_shares = 0u8;
        let mut seen_indices = HashSet::new();
        let mut share_indices = Vec::with_capacity(share_paths.len());
        let mut single_share_bytes = 0u64;
        let mut total_verify_read_bytes = 0u64;

        for (idx, path) in share_paths.iter().enumerate() {
            let meta =
                fs::metadata(path).map_err(|e| format!("Cannot inspect share {path}: {e}"))?;
            let file_len = meta.len();

            if idx == 0 {
                single_share_bytes = file_len;
            }

            total_verify_read_bytes = total_verify_read_bytes
                .checked_add(file_len)
                .ok_or_else(|| "Total share size overflow".to_string())?;

            let mut file =
                File::open(path).map_err(|e| format!("Failed to open share {path}: {e}"))?;
            let header = ShareHeader::read_from(&mut file)
                .map_err(|e| format!("Invalid share header in {path}: {e}"))?;

            if !seen_indices.insert(header.share_index) {
                return Err(format!(
                    "Duplicate share index detected: #{}",
                    header.share_index
                ));
            }

            if idx == 0 {
                bundle_id = header.bundle_id;
                base_nonce_prefix = header.base_nonce_prefix;
                cipher_suite = header.cipher_suite;
                threshold = header.threshold;
                total_shares = header.total_shares;
            } else if header.bundle_id != bundle_id
                || header.cipher_suite != cipher_suite
                || header.threshold != threshold
                || header.total_shares != total_shares
                || header.base_nonce_prefix != base_nonce_prefix
            {
                return Err(
                    "Share mismatch: selected files do not belong to the same bundle.".to_string(),
                );
            }

            share_indices.push(header.share_index);
        }

        share_indices.sort_unstable();
        let meets_threshold = share_paths.len() >= threshold as usize;

        Ok(ShareInspectionPayload {
            selected_count: share_paths.len(),
            threshold,
            total_shares,
            cipher_suite: cipher_suite.code().to_string(),
            cipher_suite_name: cipher_suite.display_name().to_string(),
            share_indices,
            single_share_bytes,
            total_verify_read_bytes,
            meets_threshold,
        })
    })
    .await
    .map_err(|error| format!("Share inspection failed: {error}"))?
}

/// Attempts payload restoration across all authenticated shares in order,
/// failing over to the next share ONLY when a share's payload/archive stream
/// is corrupted or unreadable, and aborting immediately on destination errors
/// or explicit user cancellation.
#[allow(clippy::too_many_arguments)]
fn restore_with_failover(
    app: Option<&AppHandle>,
    share_paths: &[String],
    headers: &[ShareHeader],
    cipher_suite: CipherSuite,
    master_key: &[u8],
    bundle_id: [u8; 16],
    base_nonce_prefix: [u8; 16],
    target_dest: &Path,
    cancel: &AtomicBool,
) -> Result<(RestoreOutcome, u8, usize), String> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CANCELLED_MESSAGE.to_string());
    }

    let dest_meta = fs::metadata(target_dest)
        .map_err(|error| format!("Cannot access destination folder: {error}"))?;
    if !dest_meta.is_dir() {
        return Err("The output path must be an existing directory.".to_string());
    }

    let mut failure_reasons = Vec::new();

    for (attempt_idx, (path, header)) in share_paths.iter().zip(headers.iter()).enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED_MESSAGE.to_string());
        }

        if attempt_idx > 0
            && let Some(app_handle) = app
        {
            let _ = app_handle.emit(
                "status-msg",
                format!(
                    "Share #{} payload failed; failing over to Share #{}...",
                    headers[attempt_idx - 1].share_index,
                    header.share_index
                ),
            );
        }

        let file_meta = match fs::metadata(path) {
            Ok(meta) => meta,
            Err(error) => {
                failure_reasons.push(format!(
                    "Share #{}: cannot inspect share file ({error})",
                    header.share_index
                ));
                continue;
            }
        };

        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(error) => {
                failure_reasons.push(format!(
                    "Share #{}: cannot reopen share file ({error})",
                    header.share_index
                ));
                continue;
            }
        };

        match ShareHeader::read_from(&mut file) {
            Ok(reopened) => {
                if reopened.bundle_id != bundle_id
                    || reopened.cipher_suite != cipher_suite
                    || reopened.base_nonce_prefix != base_nonce_prefix
                    || reopened.share_index != header.share_index
                {
                    failure_reasons.push(format!(
                        "Share #{}: share header changed on reopen",
                        header.share_index
                    ));
                    continue;
                }
            }
            Err(error) => {
                failure_reasons.push(format!(
                    "Share #{}: invalid header on reopen ({error})",
                    header.share_index
                ));
                continue;
            }
        }

        let progress_reader = ProgressReader {
            inner: file,
            app,
            total_bytes: file_meta.len(),
            bytes_read: 0,
            start_time: Instant::now(),
            last_emit: Instant::now(),
            event_name: "restore-progress",
        };
        let buffered_reader = BufReader::with_capacity(IO_BUFFER_BYTES, progress_reader);

        match restore_pipeline_classified_cancellable(
            buffered_reader,
            cipher_suite,
            master_key,
            bundle_id,
            base_nonce_prefix,
            target_dest,
            cancel,
        ) {
            Ok(outcome) => {
                return Ok((outcome, header.share_index, attempt_idx));
            }
            Err(error) => {
                if error.is_cancelled() {
                    return Err(CANCELLED_MESSAGE.to_string());
                }
                if !error.is_recoverable_with_another_share() {
                    return Err(format!("Restoration failed: {error}"));
                }
                failure_reasons.push(format!("Share #{}: {error}", header.share_index));
            }
        }
    }

    Err(format!(
        "Restoration failed across all {} selected shares ({})",
        share_paths.len(),
        failure_reasons.join("; ")
    ))
}

#[tauri::command]
pub(crate) async fn verify_action(
    app: AppHandle,
    state: State<'_, OperationControl>,
    share_paths: Vec<String>,
) -> Result<String, String> {
    if share_paths.is_empty() {
        return Err("No shares provided for verification.".to_string());
    }

    let lease = state.begin()?;

    tauri::async_runtime::spawn_blocking(move || {
        let cancel = lease.cancel_token();
        let _ = app.emit(
            "status-msg",
            "Reconstructing key & authenticating share headers...",
        );

        let mut headers: Vec<ShareHeader> = Vec::with_capacity(share_paths.len());
        let mut seen_indexes = HashSet::new();

        let mut bundle_id = [0u8; 16];
        let mut base_nonce_prefix = [0u8; 16];
        let mut cipher_suite = CipherSuite::default();
        let mut threshold = 0u8;
        let mut expected_total_shares = 0u8;
        let mut total_bytes_all_shares = 0u64;

        for (index, path) in share_paths.iter().enumerate() {
            if lease.is_cancelled() {
                return Err(CANCELLED_MESSAGE.to_string());
            }

            let metadata = fs::metadata(path)
                .map_err(|error| format!("Cannot inspect share {path}: {error}"))?;
            total_bytes_all_shares = total_bytes_all_shares
                .checked_add(metadata.len())
                .ok_or_else(|| "Total verification byte size overflow".to_string())?;

            let mut file = File::open(path)
                .map_err(|error| format!("Failed to open share {path}: {error}"))?;

            let header = ShareHeader::read_from(&mut file)
                .map_err(|error| format!("Invalid share header in {path}: {error}"))?;

            if !seen_indexes.insert(header.share_index) {
                return Err(format!(
                    "Duplicate share index detected: {}",
                    header.share_index
                ));
            }

            if index == 0 {
                bundle_id = header.bundle_id;
                base_nonce_prefix = header.base_nonce_prefix;
                cipher_suite = header.cipher_suite;
                threshold = header.threshold;
                expected_total_shares = header.total_shares;
            } else if header.bundle_id != bundle_id
                || header.cipher_suite != cipher_suite
                || header.threshold != threshold
                || header.total_shares != expected_total_shares
                || header.base_nonce_prefix != base_nonce_prefix
            {
                return Err("Share mismatch: files do not belong to the same bundle.".to_string());
            }

            headers.push(header);
        }

        if headers.len() < threshold as usize {
            return Err(format!(
                "Insufficient shares for threshold verification: selected {}, but need at least {}.",
                headers.len(),
                threshold
            ));
        }

        let key_share_refs: Vec<&Zeroizing<Vec<u8>>> =
            headers.iter().map(|h| &h.ssss_share_data).collect();
        let master_key: Zeroizing<Vec<u8>> =
            reconstruct_key(&key_share_refs, threshold, cipher_suite.master_key_len())
                .map_err(|error| format!("Failed to reconstruct the master key: {error}"))?;

        for header in &headers {
            header.verify_auth(&master_key).map_err(|error| {
                format!(
                    "Share {} failed header HMAC authentication: {error}",
                    header.share_index
                )
            })?;
        }

        let start_time = Instant::now();
        let mut last_emit = Instant::now();
        let mut cumulative_bytes_read = 0u64;
        let mut last_report = None;

        for (i, path) in share_paths.iter().enumerate() {
            if lease.is_cancelled() {
                return Err(CANCELLED_MESSAGE.to_string());
            }

            let _ = app.emit(
                "status-msg",
                format!(
                    "Verifying share {} of {} in memory (parallel AEAD + TAR audit)...",
                    i + 1,
                    share_paths.len()
                ),
            );

            let mut file = File::open(path)
                .map_err(|error| format!("Failed to reopen share {path}: {error}"))?;
            let header = ShareHeader::read_from(&mut file)
                .map_err(|error| format!("Invalid share header in {path}: {error}"))?;

            let reader = ProgressReader {
                inner: file,
                app: Some(&app),
                total_bytes: total_bytes_all_shares,
                bytes_read: cumulative_bytes_read,
                start_time,
                last_emit,
                event_name: "restore-progress",
            };
            let mut buffered = BufReader::with_capacity(IO_BUFFER_BYTES, reader);

            let report = verify_payload_stream_cancellable(
                &mut buffered,
                cipher_suite,
                &master_key,
                bundle_id,
                base_nonce_prefix,
                &cancel,
            )
            .map_err(|error| {
                if lease.is_cancelled() {
                    CANCELLED_MESSAGE.to_string()
                } else {
                    format!(
                        "Share #{} ({path}) failed payload verification: {error}",
                        header.share_index
                    )
                }
            })?;

            let inner_reader = buffered.into_inner();
            cumulative_bytes_read = inner_reader.bytes_read;
            last_emit = inner_reader.last_emit;
            last_report = Some(report);
        }

        let _ = app.emit(
            "restore-progress",
            ProgressPayload {
                percent: 100.0,
                eta_seconds: 0.0,
            },
        );
        let _ = app.emit("status-msg", "Verification complete!");

        let summary = last_report.ok_or_else(|| "Verification produced no report.".to_string())?;

        Ok(format!(
            "Verified {} of {} shares (Threshold: {}, Cipher: {}): 100% Intact. Archive contains {} files and {} folders ({} B plaintext across {} authenticated chunks). Zero files written to disk.",
            share_paths.len(),
            expected_total_shares,
            threshold,
            cipher_suite.display_name(),
            summary.files_verified,
            summary.dirs_verified,
            summary.plaintext_bytes_verified,
            summary.chunks_verified
        ))
    })
    .await
    .map_err(|error| format!("Verification worker failed: {error}"))?
}

#[tauri::command]
pub(crate) async fn restore_action(
    app: AppHandle,
    state: State<'_, OperationControl>,
    share_paths: Vec<String>,
    output_dir: String,
) -> Result<String, String> {
    if share_paths.is_empty() {
        return Err("No shares provided for restoration.".to_string());
    }

    let lease = state.begin()?;

    tauri::async_runtime::spawn_blocking(move || {
        let cancel = lease.cancel_token();
        let _ = app.emit("status-msg", "Authenticating headers & decrypting stream...");

        let mut headers: Vec<ShareHeader> = Vec::with_capacity(share_paths.len());
        let mut seen_indexes = HashSet::new();

        let mut bundle_id = [0u8; 16];
        let mut base_nonce_prefix = [0u8; 16];
        let mut cipher_suite = CipherSuite::default();
        let mut threshold = 0u8;
        let mut expected_total_shares = 0u8;

        for (index, path) in share_paths.iter().enumerate() {
            if lease.is_cancelled() {
                return Err(CANCELLED_MESSAGE.to_string());
            }

            let mut file = File::open(path)
                .map_err(|error| format!("Failed to open share {path}: {error}"))?;

            let header = ShareHeader::read_from(&mut file)
                .map_err(|error| format!("Invalid share header in {path}: {error}"))?;

            if !seen_indexes.insert(header.share_index) {
                return Err(format!(
                    "Duplicate share index detected: {}",
                    header.share_index
                ));
            }

            if index == 0 {
                bundle_id = header.bundle_id;
                base_nonce_prefix = header.base_nonce_prefix;
                cipher_suite = header.cipher_suite;
                threshold = header.threshold;
                expected_total_shares = header.total_shares;
            } else if header.bundle_id != bundle_id
                || header.cipher_suite != cipher_suite
                || header.threshold != threshold
                || header.total_shares != expected_total_shares
                || header.base_nonce_prefix != base_nonce_prefix
            {
                return Err("Share mismatch: files do not belong to the same bundle.".to_string());
            }

            headers.push(header);
        }

        if headers.len() < threshold as usize {
            return Err(format!(
                "Insufficient shares: received {}, but need at least {}.",
                headers.len(),
                threshold
            ));
        }

        let key_share_refs: Vec<&Zeroizing<Vec<u8>>> =
            headers.iter().map(|h| &h.ssss_share_data).collect();
        let master_key: Zeroizing<Vec<u8>> =
            reconstruct_key(&key_share_refs, threshold, cipher_suite.master_key_len())
                .map_err(|error| format!("Failed to reconstruct the master key: {error}"))?;

        for header in &headers {
            header.verify_auth(&master_key).map_err(|error| {
                format!(
                    "Share {} failed header authentication: {error}",
                    header.share_index
                )
            })?;
        }

        let target_dest = Path::new(&output_dir);
        let (outcome, used_share_index, attempt_idx) = restore_with_failover(
            Some(&app),
            &share_paths,
            &headers,
            cipher_suite,
            &master_key,
            bundle_id,
            base_nonce_prefix,
            target_dest,
            &cancel,
        )?;

        let _ = app.emit(
            "restore-progress",
            ProgressPayload {
                percent: 100.0,
                eta_seconds: 0.0,
            },
        );
        let _ = app.emit("status-msg", "Completed!");

        let mut message = if attempt_idx > 0 {
            format!(
                "Success [{}] (recovered via Share #{} after earlier share payload error): Files restored to {}",
                cipher_suite.display_name(),
                used_share_index,
                outcome.path.display()
            )
        } else {
            format!(
                "Success [{}]: Files restored to {}",
                cipher_suite.display_name(),
                outcome.path.display()
            )
        };

        if let Some(notice) = outcome.durability_warning {
            if outcome.durability.has_errors() {
                message.push_str("\nWarning: ");
            } else {
                message.push_str("\nNote: ");
            }
            message.push_str(&notice);
        }

        Ok(message)
    })
    .await
    .map_err(|error| format!("Restoration worker failed: {error}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use ombracrux_core::hygiene::HYGIENE_LOCK_FILE_NAME;
    use ombracrux_core::split::split_directory;
    use std::path::PathBuf;
    use tempfile::tempdir;

    const ALL_SUITES: [CipherSuite; 3] = [
        CipherSuite::XChaCha20Poly1305,
        CipherSuite::Aes256GcmSiv,
        CipherSuite::CascadedXChaChaAes256GcmSiv,
    ];

    fn non_lock_entry_count(dir: &Path) -> usize {
        fs::read_dir(dir)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .ok()
                    .and_then(|e| e.file_name().to_str().map(str::to_owned))
                    .as_deref()
                    != Some(HYGIENE_LOCK_FILE_NAME)
            })
            .count()
    }

    #[test]
    fn restore_aborts_immediately_without_failover_when_cancelled() {
        let suite = CipherSuite::XChaCha20Poly1305;
        let temp = tempdir().unwrap();
        let src = temp.path().join("src");
        let shares_dir = temp.path().join("shares");
        let restore_dir = temp.path().join("restored");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&shares_dir).unwrap();
        fs::create_dir_all(&restore_dir).unwrap();
        fs::write(src.join("data.txt"), b"cancel test").unwrap();

        let share_paths_buf: Vec<PathBuf> = (1..=2)
            .map(|i| shares_dir.join(format!("Vault.part{i}.ombracrx")))
            .collect();
        let files: Vec<File> = share_paths_buf
            .iter()
            .map(|p| File::create(p).unwrap())
            .collect();

        split_directory(&src, files, 2, 2, suite).unwrap();

        let share_strings: Vec<String> = share_paths_buf
            .iter()
            .map(|p| p.to_str().unwrap().to_string())
            .collect();

        let mut headers = Vec::new();
        for path in &share_paths_buf {
            let mut f = File::open(path).unwrap();
            headers.push(ShareHeader::read_from(&mut f).unwrap());
        }

        let key_refs: Vec<&Zeroizing<Vec<u8>>> =
            headers.iter().map(|h| &h.ssss_share_data).collect();
        let master_key = reconstruct_key(&key_refs, 2, suite.master_key_len()).unwrap();
        let cancel = AtomicBool::new(true);

        let err = restore_with_failover(
            None,
            &share_strings,
            &headers,
            suite,
            &master_key,
            headers[0].bundle_id,
            headers[0].base_nonce_prefix,
            &restore_dir,
            &cancel,
        )
        .unwrap_err();

        assert_eq!(err, CANCELLED_MESSAGE);
        assert_eq!(non_lock_entry_count(&restore_dir), 0);
    }

    #[test]
    fn restore_fails_over_to_next_share_when_first_payload_is_corrupted() {
        for suite in ALL_SUITES {
            let temp = tempdir().unwrap();
            let src = temp.path().join("src");
            let shares_dir = temp.path().join("shares");
            let restore_dir = temp.path().join("restored");
            fs::create_dir_all(&src).unwrap();
            fs::create_dir_all(&shares_dir).unwrap();
            fs::create_dir_all(&restore_dir).unwrap();
            fs::write(src.join("important.txt"), b"resilient threshold data").unwrap();

            let share_paths_buf: Vec<PathBuf> = (1..=2)
                .map(|i| shares_dir.join(format!("Vault.part{i}.ombracrx")))
                .collect();
            let files: Vec<File> = share_paths_buf
                .iter()
                .map(|p| File::create(p).unwrap())
                .collect();

            split_directory(&src, files, 2, 2, suite).unwrap();

            let mut share1_bytes = fs::read(&share_paths_buf[0]).unwrap();
            let last_idx = share1_bytes.len() - 5;
            share1_bytes[last_idx] ^= 0xFF;
            fs::write(&share_paths_buf[0], &share1_bytes).unwrap();

            let share_strings: Vec<String> = share_paths_buf
                .iter()
                .map(|p| p.to_str().unwrap().to_string())
                .collect();

            let mut headers = Vec::new();
            for path in &share_paths_buf {
                let mut f = File::open(path).unwrap();
                let h = ShareHeader::read_from(&mut f).unwrap();
                assert_eq!(h.cipher_suite, suite);
                headers.push(h);
            }

            let key_refs: Vec<&Zeroizing<Vec<u8>>> =
                headers.iter().map(|h| &h.ssss_share_data).collect();
            let master_key = reconstruct_key(&key_refs, 2, suite.master_key_len()).unwrap();
            for h in &headers {
                h.verify_auth(&master_key).unwrap();
            }

            let cancel = AtomicBool::new(false);
            let (outcome, used_share_index, attempt_idx) = restore_with_failover(
                None,
                &share_strings,
                &headers,
                suite,
                &master_key,
                headers[0].bundle_id,
                headers[0].base_nonce_prefix,
                &restore_dir,
                &cancel,
            )
            .unwrap();

            assert_eq!(attempt_idx, 1);
            assert_eq!(used_share_index, 2);
            assert!(!outcome.durability.has_errors());
            if outcome.durability.is_fully_synced() {
                assert!(outcome.durability_warning.is_none());
            } else {
                assert!(outcome.durability_warning.is_some());
            }
            assert_eq!(
                fs::read(outcome.path.join("important.txt")).unwrap(),
                b"resilient threshold data"
            );
        }
    }

    #[test]
    fn restore_fails_over_across_multiple_damaged_shares_and_cleans_staging() {
        for suite in ALL_SUITES {
            let temp = tempdir().unwrap();
            let src = temp.path().join("src");
            let shares_dir = temp.path().join("shares");
            let restore_dir = temp.path().join("restored");
            fs::create_dir_all(&src).unwrap();
            fs::create_dir_all(&shares_dir).unwrap();
            fs::create_dir_all(&restore_dir).unwrap();
            fs::write(src.join("multi.txt"), b"survived two damaged shares").unwrap();

            let share_paths_buf: Vec<PathBuf> = (1..=3)
                .map(|i| shares_dir.join(format!("Vault.part{i}.ombracrx")))
                .collect();
            let files: Vec<File> = share_paths_buf
                .iter()
                .map(|p| File::create(p).unwrap())
                .collect();

            split_directory(&src, files, 2, 3, suite).unwrap();

            let mut s1 = fs::read(&share_paths_buf[0]).unwrap();
            s1.truncate(s1.len() - 25);
            fs::write(&share_paths_buf[0], &s1).unwrap();

            let mut s2 = fs::read(&share_paths_buf[1]).unwrap();
            let idx = s2.len() - 6;
            s2[idx] ^= 0xAA;
            fs::write(&share_paths_buf[1], &s2).unwrap();

            let share_strings: Vec<String> = share_paths_buf
                .iter()
                .map(|p| p.to_str().unwrap().to_string())
                .collect();

            let mut headers = Vec::new();
            for path in &share_paths_buf {
                let mut f = File::open(path).unwrap();
                headers.push(ShareHeader::read_from(&mut f).unwrap());
            }

            let key_refs: Vec<&Zeroizing<Vec<u8>>> =
                headers.iter().map(|h| &h.ssss_share_data).collect();
            let master_key = reconstruct_key(&key_refs, 2, suite.master_key_len()).unwrap();
            let cancel = AtomicBool::new(false);

            let (outcome, used_share_index, attempt_idx) = restore_with_failover(
                None,
                &share_strings,
                &headers,
                suite,
                &master_key,
                headers[0].bundle_id,
                headers[0].base_nonce_prefix,
                &restore_dir,
                &cancel,
            )
            .unwrap();

            assert_eq!(attempt_idx, 2);
            assert_eq!(used_share_index, 3);
            assert!(!outcome.durability.has_errors());
            if outcome.durability.is_fully_synced() {
                assert!(outcome.durability_warning.is_none());
            } else {
                assert!(outcome.durability_warning.is_some());
            }
            assert_eq!(
                fs::read(outcome.path.join("multi.txt")).unwrap(),
                b"survived two damaged shares"
            );
            assert_eq!(non_lock_entry_count(&restore_dir), 1);
        }
    }

    #[test]
    fn restore_leaves_no_staging_directories_when_all_shares_are_damaged() {
        let suite = CipherSuite::CascadedXChaChaAes256GcmSiv;
        let temp = tempdir().unwrap();
        let src = temp.path().join("src");
        let shares_dir = temp.path().join("shares");
        let restore_dir = temp.path().join("restored");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&shares_dir).unwrap();
        fs::create_dir_all(&restore_dir).unwrap();
        fs::write(src.join("data.txt"), b"all shares will be damaged").unwrap();

        let share_paths_buf: Vec<PathBuf> = (1..=2)
            .map(|i| shares_dir.join(format!("Vault.part{i}.ombracrx")))
            .collect();
        let files: Vec<File> = share_paths_buf
            .iter()
            .map(|p| File::create(p).unwrap())
            .collect();

        split_directory(&src, files, 2, 2, suite).unwrap();

        for path in &share_paths_buf {
            let mut bytes = fs::read(path).unwrap();
            let last = bytes.len() - 4;
            bytes[last] ^= 0x55;
            fs::write(path, &bytes).unwrap();
        }

        let share_strings: Vec<String> = share_paths_buf
            .iter()
            .map(|p| p.to_str().unwrap().to_string())
            .collect();

        let mut headers = Vec::new();
        for path in &share_paths_buf {
            let mut f = File::open(path).unwrap();
            headers.push(ShareHeader::read_from(&mut f).unwrap());
        }

        let key_refs: Vec<&Zeroizing<Vec<u8>>> =
            headers.iter().map(|h| &h.ssss_share_data).collect();
        let master_key = reconstruct_key(&key_refs, 2, suite.master_key_len()).unwrap();
        let cancel = AtomicBool::new(false);

        let err = restore_with_failover(
            None,
            &share_strings,
            &headers,
            suite,
            &master_key,
            headers[0].bundle_id,
            headers[0].base_nonce_prefix,
            &restore_dir,
            &cancel,
        )
        .unwrap_err();

        assert!(err.contains("Restoration failed across all 2 selected shares"));
        assert_eq!(non_lock_entry_count(&restore_dir), 0);
    }

    #[cfg(unix)]
    #[test]
    fn restore_aborts_immediately_without_failover_on_destination_permission_error() {
        use std::os::unix::fs::PermissionsExt;

        let suite = CipherSuite::Aes256GcmSiv;
        let temp = tempdir().unwrap();
        let src = temp.path().join("src");
        let shares_dir = temp.path().join("shares");
        let readonly_dest = temp.path().join("readonly_dest");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&shares_dir).unwrap();
        fs::create_dir_all(&readonly_dest).unwrap();
        fs::write(src.join("data.txt"), b"permission test").unwrap();

        let share_paths_buf: Vec<PathBuf> = (1..=2)
            .map(|i| shares_dir.join(format!("Vault.part{i}.ombracrx")))
            .collect();
        let files: Vec<File> = share_paths_buf
            .iter()
            .map(|p| File::create(p).unwrap())
            .collect();

        split_directory(&src, files, 2, 2, suite).unwrap();

        let share_strings: Vec<String> = share_paths_buf
            .iter()
            .map(|p| p.to_str().unwrap().to_string())
            .collect();

        let mut headers = Vec::new();
        for path in &share_paths_buf {
            let mut f = File::open(path).unwrap();
            headers.push(ShareHeader::read_from(&mut f).unwrap());
        }

        let key_refs: Vec<&Zeroizing<Vec<u8>>> =
            headers.iter().map(|h| &h.ssss_share_data).collect();
        let master_key = reconstruct_key(&key_refs, 2, suite.master_key_len()).unwrap();
        let cancel = AtomicBool::new(false);

        fs::set_permissions(&readonly_dest, fs::Permissions::from_mode(0o555)).unwrap();

        let err = restore_with_failover(
            None,
            &share_strings,
            &headers,
            suite,
            &master_key,
            headers[0].bundle_id,
            headers[0].base_nonce_prefix,
            &readonly_dest,
            &cancel,
        )
        .unwrap_err();

        fs::set_permissions(&readonly_dest, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(
            err.contains("Destination error"),
            "Expected immediate Destination error, got: {err}"
        );
        assert!(!err.contains("across all 2 selected shares"));
    }
}
