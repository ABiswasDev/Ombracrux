use std::fs;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use fs2::available_space;
use tauri::{AppHandle, Emitter, State};

use ombracrux_core::ShareOutputTransaction;
use ombracrux_core::format::CipherSuite;
use ombracrux_core::fs_guard::{ensure_real_directory, path_entry_exists};
use ombracrux_core::hygiene::DirectoryHygieneLock;
use ombracrux_core::manifest::write_recovery_files_locked;
use ombracrux_core::preflight::{PreflightReport, scan_preflight};
use ombracrux_core::split::split_directory_cancellable;

use crate::state::{
    CANCELLED_MESSAGE, IO_BUFFER_BYTES, OperationControl, ProgressPayload, ProgressWriter,
};

#[derive(Clone, serde::Serialize)]
pub(crate) struct PreflightPayload {
    files_scanned: u64,
    dirs_scanned: u64,
    source_bytes: u64,
    total_tar_bytes: u64,
    shares_to_create: u8,
    cipher_suite: String,
    cipher_suite_name: String,
    estimated_share_bytes: u64,
    estimated_total_output_bytes: u64,
    available_output_bytes: Option<u64>,
    insufficient_space: bool,
}

/// Canonicalize both directories, reject output inside the source tree,
/// and perform a single unified preflight scan via `ombracrux_core::preflight`.
fn validate_split_paths(
    input_dir: &str,
    output_dir: &str,
    total_shares: u8,
    cipher_suite: CipherSuite,
) -> Result<(PathBuf, PathBuf, PreflightReport), String> {
    let raw_source = Path::new(input_dir);
    ensure_real_directory(raw_source, "source directory").map_err(|e| e.to_string())?;

    let raw_output = Path::new(output_dir);
    ensure_real_directory(raw_output, "output directory").map_err(|e| e.to_string())?;

    let source_path = fs::canonicalize(raw_source)
        .map_err(|error| format!("Cannot resolve source directory: {error}"))?;

    let output_path = fs::canonicalize(raw_output)
        .map_err(|error| format!("Cannot resolve output directory: {error}"))?;

    if !source_path.is_dir() {
        return Err("The source path must be an existing directory".to_string());
    }

    if !output_path.is_dir() {
        return Err("The output path must be an existing directory".to_string());
    }

    // Includes equality: choosing the source itself as the output is rejected.
    if output_path.starts_with(&source_path) {
        return Err(
            "Unsafe output location: choose a directory outside the source directory tree."
                .to_string(),
        );
    }

    let report =
        scan_preflight(&source_path, total_shares, cipher_suite).map_err(|e| e.to_string())?;

    Ok((source_path, output_path, report))
}

fn valid_vault_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '_' || character == '-'
        })
}

fn query_available_space(output_dir: &Option<String>) -> Option<u64> {
    match output_dir {
        Some(dir) if !dir.trim().is_empty() => {
            let out_path = Path::new(dir);
            if out_path.exists() {
                available_space(out_path).ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

#[tauri::command]
pub(crate) async fn check_output_space(output_dir: String) -> Result<Option<u64>, String> {
    tauri::async_runtime::spawn_blocking(move || Ok(query_available_space(&Some(output_dir))))
        .await
        .map_err(|error| format!("Disk space check task failed: {error}"))?
}

#[tauri::command]
pub(crate) async fn preview_split(
    input_dir: String,
    output_dir: Option<String>,
    total_shares: u8,
    cipher_suite: Option<String>,
) -> Result<PreflightPayload, String> {
    if total_shares < 2 {
        return Err("Total shares must be between 2 and 255.".to_string());
    }

    let suite = match cipher_suite.as_deref() {
        Some(code) if !code.trim().is_empty() => {
            CipherSuite::from_code(code).map_err(|error| error.to_string())?
        }
        _ => CipherSuite::default(),
    };

    tauri::async_runtime::spawn_blocking(move || {
        let raw_source = Path::new(&input_dir);
        ensure_real_directory(raw_source, "source directory").map_err(|e| e.to_string())?;

        let source_path = fs::canonicalize(raw_source)
            .map_err(|error| format!("Cannot resolve source directory: {error}"))?;

        let report =
            scan_preflight(&source_path, total_shares, suite).map_err(|error| error.to_string())?;

        let available_output_bytes = query_available_space(&output_dir);

        let insufficient_space = available_output_bytes
            .map(|avail| report.estimated_total_output_bytes > avail)
            .unwrap_or(false);

        Ok(PreflightPayload {
            files_scanned: report.files_scanned,
            dirs_scanned: report.dirs_scanned,
            source_bytes: report.source_bytes,
            total_tar_bytes: report.total_tar_bytes,
            shares_to_create: report.shares_to_create,
            cipher_suite: report.cipher_suite.code().to_string(),
            cipher_suite_name: report.cipher_suite.display_name().to_string(),
            estimated_share_bytes: report.estimated_share_bytes,
            estimated_total_output_bytes: report.estimated_total_output_bytes,
            available_output_bytes,
            insufficient_space,
        })
    })
    .await
    .map_err(|error| format!("Preflight scan task failed: {error}"))?
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn split_action(
    app: AppHandle,
    state: State<'_, OperationControl>,
    input_dir: String,
    vault_name: String,
    output_dir: String,
    threshold: u8,
    total_shares: u8,
    cipher_suite: String,
    export_manifest: bool,
) -> Result<String, String> {
    if !valid_vault_name(&vault_name) {
        return Err(
            "Vault name may contain only ASCII letters, digits, underscores and hyphens."
                .to_string(),
        );
    }

    if total_shares == 0 || threshold == 0 || threshold > total_shares {
        return Err("Invalid threshold: require 1 <= threshold <= total shares.".to_string());
    }

    let suite = CipherSuite::from_code(&cipher_suite).map_err(|error| error.to_string())?;
    let lease = state.begin()?;

    tauri::async_runtime::spawn_blocking(move || {
        let cancel = lease.cancel_token();

        if lease.is_cancelled() {
            return Err(CANCELLED_MESSAGE.to_string());
        }

        // Single unified directory scan and path validation.
        let (input_path, output_path, report) =
            validate_split_paths(&input_dir, &output_dir, total_shares, suite)?;

        if lease.is_cancelled() {
            return Err(CANCELLED_MESSAGE.to_string());
        }

        if let Ok(avail) = available_space(&output_path)
            && report.estimated_total_output_bytes > avail
        {
            return Err(format!(
                "Insufficient disk space on destination drive: requires ~{:.1} GB, but only {:.1} GB is available.",
                report.estimated_total_output_bytes as f64 / 1_073_741_824.0,
                avail as f64 / 1_073_741_824.0
            ));
        }

        let _ = app.emit(
            "status-msg",
            format!("Encrypting shares in parallel ({})...", suite.display_name()),
        );

        let final_paths: Vec<PathBuf> = (1..=total_shares)
            .map(|index| output_path.join(format!("{}.part{}.ombracrx", vault_name, index)))
            .collect();

        for final_path in &final_paths {
            if path_entry_exists(final_path)
                .map_err(|error| format!("Cannot inspect output path: {error}"))?
            {
                return Err(format!(
                    "Output already exists. Nothing was overwritten: {}",
                    final_path.display()
                ));
            }
        }

        if export_manifest {
            for recovery_file in [
                output_path.join(format!("{vault_name}.manifest.json")),
                output_path.join(format!("{vault_name}.recovery-card.html")),
            ] {
                if path_entry_exists(&recovery_file)
                    .map_err(|error| format!("Cannot inspect recovery output path: {error}"))?
                {
                    return Err(format!(
                        "Recovery manifest file already exists. Nothing was overwritten: {}",
                        recovery_file.display()
                    ));
                }
            }
        }

        // Acquire the shared directory hygiene lock BEFORE creating `.partial` files
        // so Rust's reverse drop order cleans temporary files before releasing the lock.
        let hygiene_lock =
            DirectoryHygieneLock::acquire_shared(&output_path).map_err(|error| error.to_string())?;

        let mut transaction = ShareOutputTransaction::new();
        let start_time = Instant::now();
        let mut output_files = Vec::with_capacity(total_shares as usize);

        for (index, final_path) in final_paths.iter().cloned().enumerate() {
            let file = transaction
                .create_partial(&output_path, final_path)
                .map_err(|error| error.to_string())?;

            output_files.push(ProgressWriter {
                inner: BufWriter::with_capacity(IO_BUFFER_BYTES, file),
                app: if index == 0 { Some(&app) } else { None },
                total_bytes: report.estimated_share_bytes,
                bytes_written: 0,
                start_time,
                last_emit: Instant::now(),
                event_name: "split-progress",
                sync_announced: false,
            });
        }

        split_directory_cancellable(
            &input_path,
            output_files,
            threshold,
            total_shares,
            suite,
            Arc::clone(&cancel),
        )
        .map_err(|error| {
            if lease.is_cancelled() {
                CANCELLED_MESSAGE.to_string()
            } else {
                format!("Encryption failed: {error}")
            }
        })?;

        if lease.is_cancelled() {
            return Err(CANCELLED_MESSAGE.to_string());
        }

        let _ = app.emit("status-msg", "Committing finalized shares...");
        let commit_durability = transaction.commit().map_err(|error| error.to_string())?;

        let mut completion_note = format!(
            "Created {} encrypted shares [{}] in {}",
            total_shares,
            suite.display_name(),
            output_path.display()
        );

        let mut warnings = Vec::new();
        let mut notes = Vec::new();
        if let Some(notice) = commit_durability.format_notice(&format!(
            "Shares were published in {}",
            output_path.display()
        )) {
            if commit_durability.has_errors() {
                warnings.push(notice);
            } else {
                notes.push(notice);
            }
        }

        if export_manifest && !lease.is_cancelled() {
            let _ = app.emit(
                "status-msg",
                "Streaming SHA-256 checksums for recovery manifest & card...",
            );
            match write_recovery_files_locked(
                &output_path,
                &vault_name,
                &final_paths,
                &hygiene_lock,
            ) {
                Ok(generated) => {
                    completion_note = format!(
                        "Created {} shares [{}] + {} & {}",
                        total_shares,
                        suite.display_name(),
                        generated
                            .manifest_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("manifest.json"),
                        generated
                            .html_card_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("recovery-card.html")
                    );
                    if let Some(notice) = generated.durability_warning {
                        if generated.durability.has_errors() {
                            warnings.push(notice);
                        } else if notes.is_empty() {
                            notes.push(notice);
                        }
                    }
                }
                Err(error) => {
                    warnings.push(format!(
                        "Optional manifest/recovery card export failed ({error}). Your encrypted shares are intact."
                    ));
                }
            }
        }

        if !warnings.is_empty() {
            completion_note.push_str("\nWarning: ");
            completion_note.push_str(&warnings.join(" "));
        }
        if !notes.is_empty() {
            completion_note.push_str("\nNote: ");
            completion_note.push_str(&notes.join(" "));
        }

        let _ = app.emit(
            "split-progress",
            ProgressPayload {
                percent: 100.0,
                eta_seconds: 0.0,
            },
        );
        let _ = app.emit("status-msg", "Completed!");
        Ok(completion_note)
    })
    .await
    .map_err(|error| format!("Encryption worker failed: {error}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn rejects_output_inside_source_directory() {
        let temp = tempdir().unwrap();
        let source = temp.path().join("source");
        let output = source.join("output");

        fs::create_dir_all(&output).unwrap();

        let result = validate_split_paths(
            source.to_str().unwrap(),
            output.to_str().unwrap(),
            3,
            CipherSuite::XChaCha20Poly1305,
        );

        assert!(result.is_err());
        assert!(result.unwrap_err().contains("outside the source"));
    }
}
