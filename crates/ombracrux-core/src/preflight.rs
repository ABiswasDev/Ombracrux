use crate::crypto::CHUNK_SIZE;
use crate::format::CipherSuite;
use crate::hygiene::HYGIENE_LOCK_FILE_NAME;
use crate::tar_policy::validate_portable_relative_path;
use anyhow::{anyhow, Result};
use std::ffi::OsStr;
use std::fs;
use std::path::Path;

/// TAR uses 512-byte blocks for headers and file payload alignment.
pub const TAR_BLOCK_BYTES: u64 = 512;

/// TAR archives terminate with two 512-byte zero blocks (1024 bytes).
pub const TAR_EOF_BYTES: u64 = 1024;

/// Maximum plaintext chunk size fed into the AEAD stream pipeline (1 MiB).
pub const STREAM_CHUNK_SIZE: u64 = CHUNK_SIZE as u64;

/// Exact serialized v5 ShareHeader byte length for a given cipher suite.
pub const fn share_header_bytes(cipher_suite: CipherSuite) -> u64 {
    cipher_suite.serialized_header_len() as u64
}

/// Per-chunk encryption framing overhead (4-byte length prefix + AEAD tag bytes).
pub const fn chunk_framing_overhead(cipher_suite: CipherSuite) -> u64 {
    4 + cipher_suite.tag_overhead() as u64
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceScan {
    pub files_scanned: u64,
    pub dirs_scanned: u64,
    pub source_bytes: u64,
    pub total_tar_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightReport {
    pub files_scanned: u64,
    pub dirs_scanned: u64,
    pub source_bytes: u64,
    pub total_tar_bytes: u64,
    pub shares_to_create: u8,
    pub cipher_suite: CipherSuite,
    pub estimated_share_bytes: u64,
    pub estimated_total_output_bytes: u64,
}

#[derive(Default)]
struct ScanCounters {
    files_scanned: u64,
    dirs_scanned: u64,
    source_bytes: u64,
    tar_stream_bytes: u64,
}

fn gnu_longlink_overhead(rel_path: &Path) -> Result<u64> {
    let path_len = rel_path.as_os_str().len() as u64;
    if path_len > 100 {
        let link_payload = (path_len + 1)
            .div_ceil(TAR_BLOCK_BYTES)
            .checked_mul(TAR_BLOCK_BYTES)
            .ok_or_else(|| anyhow!("Long path TAR padding overflow"))?;
        TAR_BLOCK_BYTES
            .checked_add(link_payload)
            .ok_or_else(|| anyhow!("Long path TAR header overflow"))
    } else {
        Ok(0)
    }
}

fn scan_directory_recursive(
    root_dir: &Path,
    current_dir: &Path,
    counters: &mut ScanCounters,
) -> Result<()> {
    let entries = fs::read_dir(current_dir).map_err(|error| {
        anyhow!(
            "Cannot read source directory {}: {error}",
            current_dir.display()
        )
    })?;

    for entry_result in entries {
        let entry = entry_result
            .map_err(|error| anyhow!("Cannot inspect a source directory entry: {error}"))?;

        let entry_path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|error| anyhow!("Cannot inspect {}: {error}", entry_path.display()))?;

        if file_type.is_symlink() {
            return Err(anyhow!(
                "Symlinks are not currently supported in source directories: {}",
                entry_path.display()
            ));
        }

        // Skip only the internal root-level Hygiene coordination lock file.
        // Nested user files with the same name are preserved.
        if current_dir == root_dir
            && file_type.is_file()
            && entry.file_name() == OsStr::new(HYGIENE_LOCK_FILE_NAME)
        {
            continue;
        }

        let rel_path = entry_path
            .strip_prefix(root_dir)
            .map_err(|error| anyhow!("Failed to compute relative path: {error}"))?;

        validate_portable_relative_path(rel_path)?;
        let long_path_bytes = gnu_longlink_overhead(rel_path)?;

        if file_type.is_dir() {
            counters.dirs_scanned = counters
                .dirs_scanned
                .checked_add(1)
                .ok_or_else(|| anyhow!("Directory count overflow"))?;

            let dir_tar_bytes = TAR_BLOCK_BYTES
                .checked_add(long_path_bytes)
                .ok_or_else(|| anyhow!("Directory TAR header overflow"))?;

            counters.tar_stream_bytes = counters
                .tar_stream_bytes
                .checked_add(dir_tar_bytes)
                .ok_or_else(|| anyhow!("Archive size estimation overflow"))?;

            scan_directory_recursive(root_dir, &entry_path, counters)?;
        } else if file_type.is_file() {
            let metadata = entry.metadata().map_err(|error| {
                anyhow!("Cannot read metadata for {}: {error}", entry_path.display())
            })?;

            let file_len = metadata.len();

            counters.files_scanned = counters
                .files_scanned
                .checked_add(1)
                .ok_or_else(|| anyhow!("File count overflow"))?;

            counters.source_bytes = counters
                .source_bytes
                .checked_add(file_len)
                .ok_or_else(|| anyhow!("Source directory size overflow"))?;

            let padded_payload = file_len
                .div_ceil(TAR_BLOCK_BYTES)
                .checked_mul(TAR_BLOCK_BYTES)
                .ok_or_else(|| anyhow!("Archive padding size overflow"))?;

            let entry_tar_bytes = TAR_BLOCK_BYTES
                .checked_add(long_path_bytes)
                .and_then(|v| v.checked_add(padded_payload))
                .ok_or_else(|| anyhow!("Archive entry size overflow"))?;

            counters.tar_stream_bytes = counters
                .tar_stream_bytes
                .checked_add(entry_tar_bytes)
                .ok_or_else(|| anyhow!("Archive stream size overflow"))?;
        } else {
            return Err(anyhow!(
                "Unsupported filesystem entry in source directory: {}",
                entry_path.display()
            ));
        }
    }

    Ok(())
}

/// Scans a source directory once without following symlinks and returns
/// raw counts and the unencrypted TAR stream byte length.
pub fn scan_source_directory(source_dir: &Path) -> Result<SourceScan> {
    let root_meta = fs::symlink_metadata(source_dir)
        .map_err(|error| anyhow!("Cannot inspect source directory: {error}"))?;

    if root_meta.file_type().is_symlink() {
        return Err(anyhow!(
            "Symlinks are not currently supported as the source directory: {}",
            source_dir.display()
        ));
    }

    if !root_meta.is_dir() {
        return Err(anyhow!("The selected source path must be a directory"));
    }

    let mut counters = ScanCounters::default();
    scan_directory_recursive(source_dir, source_dir, &mut counters)?;

    let total_tar_bytes = counters
        .tar_stream_bytes
        .checked_add(TAR_EOF_BYTES)
        .ok_or_else(|| anyhow!("TAR size estimation overflow"))?;

    Ok(SourceScan {
        files_scanned: counters.files_scanned,
        dirs_scanned: counters.dirs_scanned,
        source_bytes: counters.source_bytes,
        total_tar_bytes,
    })
}

/// Computes per-share and total output byte estimates from an existing `SourceScan`
/// without performing any additional filesystem I/O.
pub fn estimate_from_scan(
    scan: &SourceScan,
    total_shares: u8,
    cipher_suite: CipherSuite,
) -> Result<PreflightReport> {
    if total_shares == 0 {
        return Err(anyhow!("Total shares must be at least 1"));
    }

    let data_chunks = scan.total_tar_bytes.div_ceil(STREAM_CHUNK_SIZE).max(1);
    // Include framing for all data chunks plus the final authenticated EOF frame.
    let framing_bytes = (data_chunks + 1)
        .checked_mul(chunk_framing_overhead(cipher_suite))
        .ok_or_else(|| anyhow!("Framing estimation overflow"))?;

    let estimated_share_bytes = share_header_bytes(cipher_suite)
        .checked_add(scan.total_tar_bytes)
        .and_then(|v| v.checked_add(framing_bytes))
        .ok_or_else(|| anyhow!("Estimated share size overflow"))?;

    let estimated_total_output_bytes =
        estimated_share_bytes
            .checked_mul(u64::from(total_shares))
            .ok_or_else(|| anyhow!("Estimated total output size overflow"))?;

    Ok(PreflightReport {
        files_scanned: scan.files_scanned,
        dirs_scanned: scan.dirs_scanned,
        source_bytes: scan.source_bytes,
        total_tar_bytes: scan.total_tar_bytes,
        shares_to_create: total_shares,
        cipher_suite,
        estimated_share_bytes,
        estimated_total_output_bytes,
    })
}

/// Scans a source directory without following symlinks and estimates the resulting
/// encrypted share size and total multi-share storage consumption.
pub fn scan_preflight(
    source_dir: &Path,
    total_shares: u8,
    cipher_suite: CipherSuite,
) -> Result<PreflightReport> {
    if total_shares == 0 {
        return Err(anyhow!("Total shares must be at least 1"));
    }

    let scan = scan_source_directory(source_dir)?;
    estimate_from_scan(&scan, total_shares, cipher_suite)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::split::split_directory;
    use tempfile::tempdir;

    const ALL_SUITES: [CipherSuite; 3] = [
        CipherSuite::XChaCha20Poly1305,
        CipherSuite::Aes256GcmSiv,
        CipherSuite::CascadedXChaChaAes256GcmSiv,
    ];

    #[test]
    fn preflight_counts_files_and_matches_actual_generated_share_size() {
        let temp = tempdir().unwrap();
        let sub = temp.path().join("docs");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("a.txt"), vec![b'x'; 1000]).unwrap();
        fs::write(temp.path().join("b.txt"), vec![b'y'; 2500]).unwrap();

        for suite in ALL_SUITES {
            let report = scan_preflight(temp.path(), 3, suite).unwrap();

            assert_eq!(report.files_scanned, 2);
            assert_eq!(report.dirs_scanned, 1);
            assert_eq!(report.source_bytes, 3500);
            assert_eq!(report.shares_to_create, 3);
            assert_eq!(report.cipher_suite, suite);

            let mut buffers: Vec<Vec<u8>> = (0..3).map(|_| Vec::new()).collect();
            let writers: Vec<&mut Vec<u8>> = buffers.iter_mut().collect();

            split_directory(temp.path(), writers, 2, 3, suite).unwrap();

            for buf in &buffers {
                assert_eq!(report.estimated_share_bytes, buf.len() as u64);
            }

            assert_eq!(
                report.estimated_total_output_bytes,
                report.estimated_share_bytes * 3
            );
        }
    }

    #[test]
    fn preflight_excludes_root_hygiene_lock_but_keeps_nested_file_with_same_name() {
        let temp = tempdir().unwrap();
        let nested = temp.path().join("nested");
        fs::create_dir_all(&nested).unwrap();

        // Root-level internal lock file must be excluded.
        fs::write(temp.path().join(HYGIENE_LOCK_FILE_NAME), vec![b'L'; 64]).unwrap();
        // Normal user file at root must be included.
        fs::write(temp.path().join("real.txt"), vec![b'A'; 120]).unwrap();
        // Nested file sharing the lock filename must NOT be excluded.
        fs::write(nested.join(HYGIENE_LOCK_FILE_NAME), vec![b'B'; 80]).unwrap();

        let report = scan_preflight(temp.path(), 2, CipherSuite::XChaCha20Poly1305).unwrap();
        assert_eq!(report.files_scanned, 2);
        assert_eq!(report.dirs_scanned, 1);
        assert_eq!(report.source_bytes, 200);

        let mut buffers: Vec<Vec<u8>> = (0..2).map(|_| Vec::new()).collect();
        let writers: Vec<&mut Vec<u8>> = buffers.iter_mut().collect();
        split_directory(temp.path(), writers, 2, 2, CipherSuite::XChaCha20Poly1305).unwrap();

        for buf in &buffers {
            assert_eq!(report.estimated_share_bytes, buf.len() as u64);
        }
    }

    #[cfg(unix)]
    #[test]
    fn preflight_still_rejects_symlink_named_like_hygiene_lock() {
        use std::os::unix::fs::symlink;

        let temp = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let target = outside.path().join("outside.txt");
        fs::write(&target, b"outside").unwrap();
        symlink(&target, temp.path().join(HYGIENE_LOCK_FILE_NAME)).unwrap();

        let err = scan_preflight(temp.path(), 2, CipherSuite::XChaCha20Poly1305).unwrap_err();
        assert!(err
            .to_string()
            .contains("Symlinks are not currently supported"));
    }

    #[cfg(unix)]
    #[test]
    fn preflight_rejects_windows_nonportable_filenames() {
        for (rel_path, expected_msg) in [
            ("CON.txt", "Windows reserved device name"),
            ("AUX/nested.txt", "Windows reserved device name"),
            ("query?.txt", "characters disallowed on Windows"),
            ("trailing.", "cannot end with a space or dot"),
        ] {
            let temp = tempdir().unwrap();
            let target = temp.path().join(rel_path);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&target, b"nonportable").unwrap();

            let err = scan_preflight(temp.path(), 2, CipherSuite::XChaCha20Poly1305)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(expected_msg),
                "expected '{expected_msg}' for '{rel_path}', got: {err}"
            );
        }
    }

    #[test]
    fn preflight_rejects_zero_shares() {
        let temp = tempdir().unwrap();
        assert!(scan_preflight(temp.path(), 0, CipherSuite::XChaCha20Poly1305).is_err());
    }

    #[test]
    fn preflight_matches_actual_size_for_empty_entries_and_long_paths() {
        let temp = tempdir().unwrap();

        // 1. Empty directory
        let empty_dir = temp.path().join("empty_folder");
        fs::create_dir_all(&empty_dir).unwrap();

        // 2. Empty (0-byte) file
        fs::write(temp.path().join("empty.txt"), b"").unwrap();

        // 3. Nested path exceeding 100 bytes to trigger GNU LongLink TAR headers
        let long_dir = temp
            .path()
            .join(
                "a_very_long_directory_name_segment_for_testing_gnu_tar_longlink_headers_part_one",
            )
            .join(
                "a_very_long_directory_name_segment_for_testing_gnu_tar_longlink_headers_part_two",
            );
        fs::create_dir_all(&long_dir).unwrap();
        fs::write(long_dir.join("deep_payload.bin"), vec![b'z'; 4096]).unwrap();

        for suite in ALL_SUITES {
            let report = scan_preflight(temp.path(), 2, suite).unwrap();

            let mut buffers: Vec<Vec<u8>> = (0..2).map(|_| Vec::new()).collect();
            let writers: Vec<&mut Vec<u8>> = buffers.iter_mut().collect();

            split_directory(temp.path(), writers, 2, 2, suite).unwrap();

            for buf in &buffers {
                assert_eq!(report.estimated_share_bytes, buf.len() as u64);
            }
        }
    }
}
