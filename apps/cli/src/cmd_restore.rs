use std::collections::HashSet;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;

use ombracrux_core::format::{CipherSuite, ShareHeader};
use ombracrux_core::fs_guard::ensure_real_directory;
use ombracrux_core::restore::restore_pipeline_classified_cancellable;
use ombracrux_core::shares::{reconstruct_key, Zeroizing};
use ombracrux_core::verify::verify_payload_stream_cancellable;

use crate::cmd_clean::{emit_durability_notice, format_bytes};
use crate::{CANCELLED_MESSAGE, IO_BUFFER_BYTES};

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

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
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

pub(crate) fn cmd_inspect(
    shares: &[PathBuf],
    json_output: bool,
    cancel: &AtomicBool,
) -> Result<()> {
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

pub(crate) fn cmd_verify(shares: &[PathBuf], cancel: &AtomicBool) -> Result<()> {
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

pub(crate) fn cmd_restore(
    shares: &[PathBuf],
    output_dir: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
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
                emit_durability_notice(&outcome.durability, outcome.durability_warning.as_deref());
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
