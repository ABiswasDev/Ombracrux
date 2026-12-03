use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use fs2::available_space;

use ombracrux_core::format::CipherSuite;
use ombracrux_core::fs_guard::{ensure_real_directory, path_entry_exists};
use ombracrux_core::hygiene::DirectoryHygieneLock;
use ombracrux_core::manifest::{write_recovery_files, write_recovery_files_locked};
use ombracrux_core::preflight::scan_preflight;
use ombracrux_core::split::split_directory_cancellable;
use ombracrux_core::ShareOutputTransaction;

use crate::cmd_clean::{emit_durability_notice, format_bytes};
use crate::{CANCELLED_MESSAGE, IO_BUFFER_BYTES};

struct SyncWriter {
    inner: BufWriter<File>,
}

impl SyncWriter {
    fn new(file: File) -> Self {
        Self {
            inner: BufWriter::with_capacity(IO_BUFFER_BYTES, file),
        }
    }
}

impl Write for SyncWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()?;
        self.inner.get_ref().sync_all()
    }
}

fn valid_vault_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '_' || character == '-'
        })
}

fn parse_cipher_suite(input: &str) -> Result<CipherSuite> {
    let normalized = input.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "xchacha20" | "xchacha20-poly1305" => Ok(CipherSuite::XChaCha20Poly1305),
        "aes256gcmsiv" | "aes-256-gcm-siv" => Ok(CipherSuite::Aes256GcmSiv),
        "cascaded" | "cascaded-xchacha20-aes256-gcm-siv" => {
            Ok(CipherSuite::CascadedXChaChaAes256GcmSiv)
        }
        _ => CipherSuite::from_code(&normalized).map_err(|_| {
            anyhow!(
                "Unknown cipher suite '{input}'. Supported values: xchacha20, aes256gcmsiv, cascaded"
            )
        }),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_split(
    input: &Path,
    output: &Path,
    name: &str,
    threshold: u8,
    total_shares: u8,
    cipher_arg: &str,
    export_manifest: bool,
    cancel: Arc<AtomicBool>,
) -> Result<()> {
    if !valid_vault_name(name) {
        bail!("Vault name may contain only ASCII letters, digits, underscores, and hyphens.");
    }

    if total_shares < 2 || threshold == 0 || threshold > total_shares {
        bail!("Invalid threshold parameters: require 1 <= threshold <= shares (and shares >= 2).");
    }

    let suite = parse_cipher_suite(cipher_arg)?;

    ensure_real_directory(input, "source directory")?;
    ensure_real_directory(output, "output directory")?;

    let source_path = fs::canonicalize(input).context("Cannot resolve source directory")?;
    let output_path = fs::canonicalize(output).context("Cannot resolve output directory")?;

    if output_path.starts_with(&source_path) {
        bail!("Unsafe output location: choose a directory outside the source directory tree.");
    }

    let report = scan_preflight(&source_path, total_shares, suite)?;

    if let Ok(avail) = available_space(&output_path) {
        if report.estimated_total_output_bytes > avail {
            bail!(
                "Insufficient disk space on destination drive: requires ~{}, but only {} is available.",
                format_bytes(report.estimated_total_output_bytes),
                format_bytes(avail)
            );
        }
    }

    let final_paths: Vec<PathBuf> = (1..=total_shares)
        .map(|index| output_path.join(format!("{name}.part{index}.ombracrx")))
        .collect();

    for final_path in &final_paths {
        if path_entry_exists(final_path).context("Cannot inspect output path")? {
            bail!(
                "Output already exists. Nothing was overwritten: {}",
                final_path.display()
            );
        }
    }

    if export_manifest {
        for recovery_file in [
            output_path.join(format!("{name}.manifest.json")),
            output_path.join(format!("{name}.recovery-card.html")),
        ] {
            if path_entry_exists(&recovery_file).context("Cannot inspect recovery output path")? {
                bail!(
                    "Recovery manifest file already exists. Nothing was overwritten: {}",
                    recovery_file.display()
                );
            }
        }
    }

    // Hold the shared directory coordination lock before creating `.partial` files
    // so Rust drops `transaction` (cleaning partials) before releasing the lock.
    let hygiene_lock = DirectoryHygieneLock::acquire_shared(&output_path)?;

    let mut transaction = ShareOutputTransaction::new();
    let mut output_files = Vec::with_capacity(total_shares as usize);

    for final_path in final_paths.iter().cloned() {
        let file = transaction.create_partial(&output_path, final_path)?;
        output_files.push(SyncWriter::new(file));
    }

    eprintln!(
        "Splitting {} ({} files, {}) into {} shares (threshold: {}) using {}...",
        source_path.display(),
        report.files_scanned,
        format_bytes(report.source_bytes),
        total_shares,
        threshold,
        suite.display_name()
    );

    split_directory_cancellable(
        &source_path,
        output_files,
        threshold,
        total_shares,
        suite,
        Arc::clone(&cancel),
    )?;

    if cancel.load(Ordering::Relaxed) {
        bail!("{CANCELLED_MESSAGE}");
    }

    let commit_durability = transaction.commit()?;

    println!(
        "Created {} shares [{}] in {} (~{} per share)",
        total_shares,
        suite.display_name(),
        output_path.display(),
        format_bytes(report.estimated_share_bytes)
    );

    let commit_notice = commit_durability.format_notice(&format!(
        "Shares were published in {}",
        output_path.display()
    ));
    let commit_had_non_error_note = commit_notice.is_some() && !commit_durability.has_errors();
    emit_durability_notice(&commit_durability, commit_notice.as_deref());

    if export_manifest {
        let generated =
            write_recovery_files_locked(&output_path, name, &final_paths, &hygiene_lock)?;
        println!("Manifest:      {}", generated.manifest_path.display());
        println!("Recovery Card: {}", generated.html_card_path.display());
        if generated.durability.has_errors() || !commit_had_non_error_note {
            emit_durability_notice(
                &generated.durability,
                generated.durability_warning.as_deref(),
            );
        }
    }

    Ok(())
}

pub(crate) fn cmd_manifest(output_dir: &Path, name: &str, shares: &[PathBuf]) -> Result<()> {
    if !valid_vault_name(name) {
        bail!("Vault name may contain only ASCII letters, digits, underscores, and hyphens.");
    }
    ensure_real_directory(output_dir, "manifest output directory")?;

    let generated = write_recovery_files(output_dir, name, shares)?;
    println!("Manifest:      {}", generated.manifest_path.display());
    println!("Recovery Card: {}", generated.html_card_path.display());
    emit_durability_notice(
        &generated.durability,
        generated.durability_warning.as_deref(),
    );
    Ok(())
}
