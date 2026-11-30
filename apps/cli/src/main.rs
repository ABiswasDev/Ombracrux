use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use fs2::available_space;
use serde::Serialize;
use tempfile::{Builder as TempFileBuilder, NamedTempFile};

use ombracrux_core::crypto::CHUNK_SIZE;
use ombracrux_core::format::{CipherSuite, ShareHeader};
use ombracrux_core::fs_guard::{ensure_real_directory, path_entry_exists, sync_directory};
use ombracrux_core::hygiene::{clean_hygiene_dir, scan_hygiene_dir, DirectoryHygieneLock};
use ombracrux_core::manifest::{write_recovery_files, write_recovery_files_locked};
use ombracrux_core::preflight::scan_preflight;
use ombracrux_core::restore::restore_pipeline_classified_cancellable;
use ombracrux_core::shares::{reconstruct_key, Zeroizing};
use ombracrux_core::split::split_directory_cancellable;
use ombracrux_core::verify::verify_payload_stream_cancellable;

const IO_BUFFER_BYTES: usize = CHUNK_SIZE + 64;
const CANCELLED_MESSAGE: &str = "Operation cancelled by user";

#[derive(Parser, Debug)]
#[command(
    name = "ombracrux-cli",
    version,
    about = "Ombracrux headless CLI for passwordless Shamir threshold archive vaults"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Encrypt and split a source directory into N threshold shares (any T recover)
    Split {
        /// Source directory to archive and encrypt
        #[arg(short = 'i', long = "input")]
        input: PathBuf,

        /// Destination directory where encrypted .ombracrx shares will be written
        #[arg(short = 'o', long = "output")]
        output: PathBuf,

        /// Vault filename prefix (ASCII letters, digits, underscores, hyphens)
        #[arg(short = 'n', long = "name", default_value = "Ombracrux_Vault")]
        name: String,

        /// Minimum shares required to recover (1 <= threshold <= shares)
        #[arg(short = 't', long = "threshold")]
        threshold: u8,

        /// Total number of shares to generate (2..=255)
        #[arg(short = 's', long = "shares")]
        shares: u8,

        /// Cipher suite: xchacha20, aes256gcmsiv, or cascaded (full wire codes also accepted)
        #[arg(short = 'c', long = "cipher", default_value = "xchacha20-poly1305")]
        cipher: String,

        /// Export SHA-256 manifest (.json) and printable recovery card (.html)
        #[arg(long = "manifest")]
        manifest: bool,
    },

    /// Inspect headers and compatibility of one or more .ombracrx share files
    Inspect {
        /// Emit machine-readable JSON output
        #[arg(long = "json")]
        json: bool,

        /// Share files to inspect
        #[arg(required = true)]
        shares: Vec<PathBuf>,
    },

    /// Dry-run authenticate all selected shares completely in memory (zero disk writes)
    Verify {
        /// Share files to authenticate (must provide at least T shares)
        #[arg(required = true)]
        shares: Vec<PathBuf>,
    },

    /// Reconstruct master key and unpack recovered folder into a unique child directory
    Restore {
        /// Existing destination directory where Ombracrux-Restored-<hex> will be created
        #[arg(short = 'o', long = "output")]
        output: PathBuf,

        /// Share files to use for key reconstruction and automatic payload failover
        #[arg(required = true)]
        shares: Vec<PathBuf>,
    },

    /// Generate a SHA-256 recovery manifest (.json) and printable HTML card from existing shares
    Manifest {
        /// Output directory for <name>.manifest.json and <name>.recovery-card.html
        #[arg(short = 'o', long = "output")]
        output: PathBuf,

        /// Vault name for manifest metadata and output filenames
        #[arg(short = 'n', long = "name")]
        name: String,

        /// Completed share files belonging to the same bundle
        #[arg(required = true)]
        shares: Vec<PathBuf>,
    },

    /// Scan and remove orphaned .ombracrux-*.partial files and .ombracrx-restore-*.tmp folders
    Clean {
        /// Directory to inspect for orphaned crash artifacts
        #[arg(short = 'd', long = "dir")]
        dir: PathBuf,

        /// List orphaned artifacts without deleting anything
        #[arg(long = "dry-run")]
        dry_run: bool,
    },
}

#[derive(Serialize)]
struct InspectJsonOutput {
    format_version: u16,
    bundle_id: String,
    cipher_suite: String,
    cipher_suite_name: String,
    selected_count: usize,
    threshold: u8,
    total_shares: u8,
    share_indices: Vec<u8>,
    single_share_bytes: u64,
    total_verify_read_bytes: u64,
    meets_threshold: bool,
}

struct LoadedShareSet {
    paths: Vec<PathBuf>,
    headers: Vec<ShareHeader>,
    format_version: u16,
    bundle_id: [u8; 16],
    base_nonce_prefix: [u8; 16],
    cipher_suite: CipherSuite,
    threshold: u8,
    total_shares: u8,
    share_indices: Vec<u8>,
    single_share_bytes: u64,
    total_verify_read_bytes: u64,
}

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

/// Holds hidden temporary files until all encrypted shares finish cleanly.
struct ShareOutputTransaction {
    partial_files: Vec<Option<NamedTempFile>>,
    final_paths: Vec<PathBuf>,
    published_paths: Vec<PathBuf>,
    committed: bool,
}

impl ShareOutputTransaction {
    fn new() -> Self {
        Self {
            partial_files: Vec::new(),
            final_paths: Vec::new(),
            published_paths: Vec::new(),
            committed: false,
        }
    }

    fn create_partial(&mut self, output_dir: &Path, final_path: PathBuf) -> Result<File> {
        if path_entry_exists(&final_path).context("Cannot inspect destination")? {
            bail!(
                "Refusing to overwrite existing output: {}",
                final_path.display()
            );
        }

        if self.final_paths.iter().any(|path| path == &final_path) {
            bail!("Duplicate output path: {}", final_path.display());
        }

        let temporary = TempFileBuilder::new()
            .prefix(".ombracrux-")
            .suffix(".partial")
            .tempfile_in(output_dir)
            .context("Cannot create temporary share file")?;

        let writer = temporary
            .reopen()
            .context("Cannot open temporary share for writing")?;

        self.partial_files.push(Some(temporary));
        self.final_paths.push(final_path);

        Ok(writer)
    }

    fn rollback_published(&mut self) -> Vec<String> {
        let paths = std::mem::take(&mut self.published_paths);
        let mut failed_paths = Vec::new();
        let mut errors = Vec::new();

        for path in paths.into_iter().rev() {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    errors.push(format!("{}: {}", path.display(), error));
                    failed_paths.push(path);
                }
            }
        }

        self.published_paths = failed_paths;
        errors
    }

    /// Publishes all shares atomically without overwriting existing outputs.
    /// Returns `Ok(Some(warning))` if publication succeeded but post-publish
    /// parent directory `fsync` could not be confirmed.
    fn commit(&mut self) -> Result<Option<String>> {
        for final_path in &self.final_paths {
            if path_entry_exists(final_path)
                .with_context(|| format!("Cannot inspect destination {}", final_path.display()))?
            {
                bail!(
                    "Refusing to overwrite existing output: {}",
                    final_path.display()
                );
            }
        }

        for index in 0..self.partial_files.len() {
            let temporary = self.partial_files[index]
                .take()
                .ok_or_else(|| anyhow!("Missing temporary share file"))?;

            let final_path = self.final_paths[index].clone();

            match temporary.persist_noclobber(&final_path) {
                Ok(file) => {
                    drop(file);
                    self.published_paths.push(final_path);
                }
                Err(error) => {
                    let reason = error.error.to_string();
                    drop(error);

                    let rollback_errors = self.rollback_published();

                    if rollback_errors.is_empty() {
                        bail!(
                            "Could not publish {}: {}. Earlier published shares were rolled back.",
                            final_path.display(),
                            reason
                        );
                    }

                    bail!(
                        "Could not publish {}: {}. Rollback also failed for: {}",
                        final_path.display(),
                        reason,
                        rollback_errors.join("; ")
                    );
                }
            }
        }

        // All shares are published; mark committed before directory fsync so
        // `Drop` can never roll back already-published shares.
        self.committed = true;

        let mut synced_parents = HashSet::new();
        let mut sync_warnings = Vec::new();
        for published in &self.published_paths {
            if let Some(parent) = published.parent() {
                if synced_parents.insert(parent.to_path_buf()) {
                    if let Err(error) = sync_directory(parent) {
                        sync_warnings.push(format!("{}: {error}", parent.display()));
                    }
                }
            }
        }

        if sync_warnings.is_empty() {
            Ok(None)
        } else {
            Ok(Some(format!(
                "Shares were published, but output directory durability sync failed ({}).",
                sync_warnings.join("; ")
            )))
        }
    }
}

impl Drop for ShareOutputTransaction {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.rollback_published();
        }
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

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn format_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "0 B".to_string();
    }
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 || value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn load_share_set(share_paths: &[PathBuf], cancel: &AtomicBool) -> Result<LoadedShareSet> {
    if share_paths.is_empty() {
        bail!("No share files provided.");
    }

    let mut headers = Vec::with_capacity(share_paths.len());
    let mut share_indices = Vec::with_capacity(share_paths.len());
    let mut seen_indices = HashSet::new();

    let mut format_version = 0u16;
    let mut bundle_id = [0u8; 16];
    let mut base_nonce_prefix = [0u8; 16];
    let mut cipher_suite = CipherSuite::default();
    let mut threshold = 0u8;
    let mut total_shares = 0u8;
    let mut single_share_bytes = 0u64;
    let mut total_verify_read_bytes = 0u64;

    for (idx, path) in share_paths.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            bail!("{CANCELLED_MESSAGE}");
        }

        let meta = fs::metadata(path)
            .with_context(|| format!("Cannot inspect share {}", path.display()))?;
        let file_len = meta.len();

        if idx == 0 {
            single_share_bytes = file_len;
        }

        total_verify_read_bytes = total_verify_read_bytes
            .checked_add(file_len)
            .ok_or_else(|| anyhow!("Total share size overflow"))?;

        let mut file =
            File::open(path).with_context(|| format!("Failed to open share {}", path.display()))?;
        let header = ShareHeader::read_from(&mut file)
            .map_err(|e| anyhow!("Invalid share header in {}: {e}", path.display()))?;

        if !seen_indices.insert(header.share_index) {
            bail!("Duplicate share index detected: #{}", header.share_index);
        }

        if idx == 0 {
            format_version = header.version;
            bundle_id = header.bundle_id;
            base_nonce_prefix = header.base_nonce_prefix;
            cipher_suite = header.cipher_suite;
            threshold = header.threshold;
            total_shares = header.total_shares;
        } else if header.version != format_version
            || header.bundle_id != bundle_id
            || header.cipher_suite != cipher_suite
            || header.threshold != threshold
            || header.total_shares != total_shares
            || header.base_nonce_prefix != base_nonce_prefix
        {
            bail!("Share mismatch: selected files do not belong to the same bundle.");
        }

        share_indices.push(header.share_index);
        headers.push(header);
    }

    share_indices.sort_unstable();

    Ok(LoadedShareSet {
        paths: share_paths.to_vec(),
        headers,
        format_version,
        bundle_id,
        base_nonce_prefix,
        cipher_suite,
        threshold,
        total_shares,
        share_indices,
        single_share_bytes,
        total_verify_read_bytes,
    })
}

fn reconstruct_and_authenticate(loaded: &LoadedShareSet) -> Result<Zeroizing<Vec<u8>>> {
    if loaded.headers.len() < loaded.threshold as usize {
        bail!(
            "Insufficient shares: provided {}, but need at least {} of {}.",
            loaded.headers.len(),
            loaded.threshold,
            loaded.total_shares
        );
    }

    let key_share_refs: Vec<&Zeroizing<Vec<u8>>> =
        loaded.headers.iter().map(|h| &h.ssss_share_data).collect();

    let master_key = reconstruct_key(
        &key_share_refs,
        loaded.threshold,
        loaded.cipher_suite.master_key_len(),
    )
    .map_err(|error| anyhow!("Failed to reconstruct the master key: {error}"))?;

    for header in &loaded.headers {
        header.verify_auth(&master_key).map_err(|error| {
            anyhow!(
                "Share #{} failed header HMAC-SHA256 authentication: {error}",
                header.share_index
            )
        })?;
    }

    Ok(master_key)
}

#[allow(clippy::too_many_arguments)]
fn cmd_split(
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

    let commit_warning = transaction.commit()?;

    println!(
        "Created {} shares [{}] in {} (~{} per share)",
        total_shares,
        suite.display_name(),
        output_path.display(),
        format_bytes(report.estimated_share_bytes)
    );

    if let Some(warning) = commit_warning {
        eprintln!("Warning: {warning}");
    }

    if export_manifest {
        let generated =
            write_recovery_files_locked(&output_path, name, &final_paths, &hygiene_lock)?;
        println!("Manifest:      {}", generated.manifest_path.display());
        println!("Recovery Card: {}", generated.html_card_path.display());
        if let Some(warning) = generated.durability_warning {
            eprintln!("Warning: {warning}");
        }
    }

    Ok(())
}

fn cmd_inspect(shares: &[PathBuf], json_output: bool, cancel: &AtomicBool) -> Result<()> {
    let loaded = load_share_set(shares, cancel)?;
    let meets_threshold = loaded.paths.len() >= loaded.threshold as usize;
    let bundle_id_hex = to_hex(&loaded.bundle_id);

    if json_output {
        let payload = InspectJsonOutput {
            format_version: loaded.format_version,
            bundle_id: bundle_id_hex,
            cipher_suite: loaded.cipher_suite.code().to_string(),
            cipher_suite_name: loaded.cipher_suite.display_name().to_string(),
            selected_count: loaded.paths.len(),
            threshold: loaded.threshold,
            total_shares: loaded.total_shares,
            share_indices: loaded.share_indices,
            single_share_bytes: loaded.single_share_bytes,
            total_verify_read_bytes: loaded.total_verify_read_bytes,
            meets_threshold,
        };
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    let indices_str = loaded
        .share_indices
        .iter()
        .map(|i| format!("#{i}"))
        .collect::<Vec<_>>()
        .join(", ");

    println!("Format Version: v{}", loaded.format_version);
    println!("Bundle ID:      {bundle_id_hex}");
    println!(
        "Cipher Suite:   {} ({})",
        loaded.cipher_suite.display_name(),
        loaded.cipher_suite.code()
    );
    println!(
        "Threshold:      {} of {} (selected: {})",
        loaded.threshold,
        loaded.total_shares,
        loaded.paths.len()
    );
    println!("Share Indices:  {indices_str}");
    println!(
        "Per-Share Size: {} ({} B)",
        format_bytes(loaded.single_share_bytes),
        loaded.single_share_bytes
    );
    println!(
        "Threshold Met:  {}",
        if meets_threshold { "yes" } else { "no" }
    );

    Ok(())
}

fn cmd_verify(shares: &[PathBuf], cancel: &AtomicBool) -> Result<()> {
    let loaded = load_share_set(shares, cancel)?;
    let master_key = reconstruct_and_authenticate(&loaded)?;

    let mut last_report = None;

    for (idx, (path, expected_header)) in loaded.paths.iter().zip(loaded.headers.iter()).enumerate()
    {
        if cancel.load(Ordering::Relaxed) {
            bail!("{CANCELLED_MESSAGE}");
        }

        eprintln!(
            "Verifying share {} of {} (#{}) in memory...",
            idx + 1,
            loaded.paths.len(),
            expected_header.share_index
        );

        let mut file =
            File::open(path).with_context(|| format!("Failed to reopen {}", path.display()))?;
        let reopened = ShareHeader::read_from(&mut file)
            .map_err(|e| anyhow!("Invalid header on reopen in {}: {e}", path.display()))?;

        if reopened.bundle_id != loaded.bundle_id
            || reopened.cipher_suite != loaded.cipher_suite
            || reopened.base_nonce_prefix != loaded.base_nonce_prefix
            || reopened.share_index != expected_header.share_index
        {
            bail!(
                "Share #{} header changed on reopen: {}",
                expected_header.share_index,
                path.display()
            );
        }

        let mut buffered = BufReader::with_capacity(IO_BUFFER_BYTES, file);
        let report = verify_payload_stream_cancellable(
            &mut buffered,
            loaded.cipher_suite,
            &master_key,
            loaded.bundle_id,
            loaded.base_nonce_prefix,
            cancel,
        )
        .map_err(|err| {
            if cancel.load(Ordering::Relaxed) {
                anyhow!("{CANCELLED_MESSAGE}")
            } else {
                anyhow!(
                    "Share #{} ({}) failed payload verification: {err}",
                    expected_header.share_index,
                    path.display()
                )
            }
        })?;

        last_report = Some(report);
    }

    let summary = last_report.ok_or_else(|| anyhow!("Verification produced no report"))?;

    println!(
        "Verified {} of {} shares (Threshold: {}, Cipher: {}): 100% Intact.",
        loaded.paths.len(),
        loaded.total_shares,
        loaded.threshold,
        loaded.cipher_suite.display_name()
    );
    println!(
        "Archive contains {} files and {} folders ({} plaintext across {} authenticated chunks). Zero files written to disk.",
        summary.files_verified,
        summary.dirs_verified,
        format_bytes(summary.plaintext_bytes_verified),
        summary.chunks_verified
    );

    Ok(())
}

fn cmd_restore(shares: &[PathBuf], output_dir: &Path, cancel: &AtomicBool) -> Result<()> {
    ensure_real_directory(output_dir, "restoration output directory")?;

    let loaded = load_share_set(shares, cancel)?;
    let master_key = reconstruct_and_authenticate(&loaded)?;

    let mut failure_reasons = Vec::new();

    for (attempt_idx, (path, header)) in loaded.paths.iter().zip(loaded.headers.iter()).enumerate()
    {
        if cancel.load(Ordering::Relaxed) {
            bail!("{CANCELLED_MESSAGE}");
        }

        if attempt_idx > 0 {
            eprintln!(
                "Share #{} payload failed; failing over to Share #{}...",
                loaded.headers[attempt_idx - 1].share_index,
                header.share_index
            );
        }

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
                if reopened.bundle_id != loaded.bundle_id
                    || reopened.cipher_suite != loaded.cipher_suite
                    || reopened.base_nonce_prefix != loaded.base_nonce_prefix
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

        let buffered = BufReader::with_capacity(IO_BUFFER_BYTES, file);
        match restore_pipeline_classified_cancellable(
            buffered,
            loaded.cipher_suite,
            &master_key,
            loaded.bundle_id,
            loaded.base_nonce_prefix,
            output_dir,
            cancel,
        ) {
            Ok(outcome) => {
                if attempt_idx > 0 {
                    println!(
                        "Restored via Share #{} after failover [{}]: {}",
                        header.share_index,
                        loaded.cipher_suite.display_name(),
                        outcome.path.display()
                    );
                } else {
                    println!(
                        "Restored [{}]: {}",
                        loaded.cipher_suite.display_name(),
                        outcome.path.display()
                    );
                }
                if let Some(warning) = outcome.durability_warning {
                    eprintln!("Warning: {warning}");
                }
                return Ok(());
            }
            Err(error) => {
                if error.is_cancelled() {
                    bail!("{CANCELLED_MESSAGE}");
                }
                if !error.is_recoverable_with_another_share() {
                    bail!("Restoration failed: {error}");
                }
                failure_reasons.push(format!("Share #{}: {error}", header.share_index));
            }
        }
    }

    bail!(
        "Restoration failed across all {} selected shares ({})",
        loaded.paths.len(),
        failure_reasons.join("; ")
    )
}

fn cmd_manifest(output_dir: &Path, name: &str, shares: &[PathBuf]) -> Result<()> {
    if !valid_vault_name(name) {
        bail!("Vault name may contain only ASCII letters, digits, underscores, and hyphens.");
    }
    ensure_real_directory(output_dir, "manifest output directory")?;

    let generated = write_recovery_files(output_dir, name, shares)?;
    println!("Manifest:      {}", generated.manifest_path.display());
    println!("Recovery Card: {}", generated.html_card_path.display());
    if let Some(warning) = generated.durability_warning {
        eprintln!("Warning: {warning}");
    }
    Ok(())
}

fn cmd_clean(dir: &Path, dry_run: bool) -> Result<()> {
    if dry_run {
        let scan = scan_hygiene_dir(dir)?;

        if scan.active_operation {
            println!(
                "Directory in use: an active Ombracrux operation currently holds the lock on {}.",
                scan.target_dir.display()
            );
        }

        if scan.artifacts.is_empty() {
            println!(
                "Folder is clean. No orphaned Ombracrux temporary artifacts found in {}.",
                scan.target_dir.display()
            );
            return Ok(());
        }

        for item in &scan.artifacts {
            println!(
                "  [{}] {} ({})",
                item.kind.as_str(),
                item.name,
                format_bytes(item.size_bytes)
            );
        }

        println!(
            "Dry run: found {} temporary artifact(s) totaling {}. No files were deleted.",
            scan.artifacts.len(),
            format_bytes(scan.total_bytes)
        );
        return Ok(());
    }

    // Always acquire the exclusive lock and re-enumerate fresh inside `clean_hygiene_dir`
    // rather than trusting an earlier dry-run scan.
    let cleaned = clean_hygiene_dir(dir)?;

    if cleaned.active_operation {
        println!(
            "Skipped cleanup: directory is currently in use by an active Ombracrux operation ({} temporary artifact(s) untouched).",
            cleaned.skipped_count
        );
        return Ok(());
    }

    if cleaned.removed_count == 0 && cleaned.skipped_count == 0 {
        println!(
            "Folder is clean. No orphaned Ombracrux temporary artifacts found in {}.",
            dir.display()
        );
        return Ok(());
    }

    println!(
        "Removed {} orphaned artifact(s) ({} reclaimed, {} skipped).",
        cleaned.removed_count,
        format_bytes(cleaned.reclaimed_bytes),
        cleaned.skipped_count
    );

    Ok(())
}

fn run(cli: Cli, cancel: Arc<AtomicBool>) -> Result<()> {
    match cli.command {
        Commands::Split {
            input,
            output,
            name,
            threshold,
            shares,
            cipher,
            manifest,
        } => cmd_split(
            &input, &output, &name, threshold, shares, &cipher, manifest, cancel,
        ),
        Commands::Inspect { json, shares } => cmd_inspect(&shares, json, &cancel),
        Commands::Verify { shares } => cmd_verify(&shares, &cancel),
        Commands::Restore { output, shares } => cmd_restore(&shares, &output, &cancel),
        Commands::Manifest {
            output,
            name,
            shares,
        } => cmd_manifest(&output, &name, &shares),
        Commands::Clean { dir, dry_run } => cmd_clean(&dir, dry_run),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_signal = Arc::clone(&cancel);

    let _ = ctrlc::set_handler(move || {
        if !cancel_signal.swap(true, Ordering::Relaxed) {
            eprintln!("\nCancellation requested; cleaning up temporary files...");
        }
    });

    match run(cli, Arc::clone(&cancel)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if cancel.load(Ordering::Relaxed) {
                eprintln!("{CANCELLED_MESSAGE}. Temporary artifacts cleaned up.");
                ExitCode::from(130)
            } else {
                eprintln!("Error: {error}");
                ExitCode::FAILURE
            }
        }
    }
}
