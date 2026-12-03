use crate::crypto::{parallel_batch_limit, StreamCipher, CHUNK_SIZE};
use crate::format::CipherSuite;
use crate::fs_guard::{
    create_private_staging_dir, ensure_real_directory, publish_noclobber, remove_dir_no_symlinks,
    sync_directory, sync_tree_no_symlinks, DurabilityReport, PublishMethod,
};
use crate::hygiene::DirectoryHygieneLock;
use crate::tar_policy::TarPolicyValidator;

use byteorder::{BigEndian, ReadBytesExt};
use rayon::prelude::*;
use zeroize::Zeroizing;

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Outcome of a published restoration, separating publication success from
/// post-publish durability confirmation and reporting exact sync outcomes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOutcome {
    pub path: PathBuf,
    pub publish_method: PublishMethod,
    pub durability: DurabilityReport,
    pub durability_warning: Option<String>,
}

/// Distinguishes recoverable share/payload corruption from unrecoverable
/// destination filesystem errors or explicit user cancellation so multi-share
/// failover only retries when another share could succeed.
#[derive(Debug)]
pub enum RestoreError {
    PayloadOrArchive(io::Error),
    Destination(io::Error),
    Cancelled,
}

impl RestoreError {
    pub fn is_recoverable_with_another_share(&self) -> bool {
        matches!(self, RestoreError::PayloadOrArchive(_))
    }

    pub fn is_cancelled(&self) -> bool {
        matches!(self, RestoreError::Cancelled)
    }
}

impl fmt::Display for RestoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RestoreError::PayloadOrArchive(err) => write!(f, "{err}"),
            RestoreError::Destination(err) => write!(f, "Destination error: {err}"),
            RestoreError::Cancelled => write!(f, "Operation cancelled by user"),
        }
    }
}

impl std::error::Error for RestoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RestoreError::PayloadOrArchive(err) | RestoreError::Destination(err) => Some(err),
            RestoreError::Cancelled => None,
        }
    }
}

fn is_destination_io_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::StorageFull
            | io::ErrorKind::ReadOnlyFilesystem
            | io::ErrorKind::AlreadyExists
            | io::ErrorKind::WriteZero
    )
}

fn cancelled_io_error() -> io::Error {
    // Never use `ErrorKind::Interrupted`: `std::io::copy` and `tar::Entry::unpack_in`
    // retry `Interrupted` indefinitely.
    io::Error::other("Operation cancelled by user")
}

fn format_restore_notice(
    final_path: &Path,
    durability: &DurabilityReport,
    publish_method: PublishMethod,
) -> Option<String> {
    let summary = format!("Restored files were published to {}", final_path.display());
    let base_notice = durability.format_notice(&summary);

    if publish_method == PublishMethod::CheckedRenameFallback {
        match base_notice {
            Some(notice) => Some(format!(
                "{notice} Atomic no-clobber directory rename is unsupported on this filesystem; fell back to a rechecked rename."
            )),
            None => Some(format!(
                "{summary}; atomic no-clobber directory rename is unsupported on this filesystem, so publication fell back to a rechecked rename."
            )),
        }
    } else {
        base_notice
    }
}

struct DecryptReader<'a, R: Read> {
    reader: R,
    cipher: StreamCipher,
    bundle_id: [u8; 16],
    base_nonce_prefix: [u8; 16],
    chunk_index: u64,
    total_plaintext_len: u64,
    batch_limit: usize,
    pending_chunks: VecDeque<Zeroizing<Vec<u8>>>,
    buffer: Zeroizing<Vec<u8>>,
    buffer_pos: usize,
    final_seen: bool,
    stream_failed: bool,
    cancelled: bool,
    cancel: &'a AtomicBool,
}

impl<'a, R: Read> DecryptReader<'a, R> {
    fn new(
        reader: R,
        cipher_suite: CipherSuite,
        master_key: &[u8],
        bundle_id: [u8; 16],
        base_nonce_prefix: [u8; 16],
        cancel: &'a AtomicBool,
    ) -> io::Result<Self> {
        let cipher = StreamCipher::new(cipher_suite, master_key)?;

        Ok(Self {
            reader,
            cipher,
            bundle_id,
            base_nonce_prefix,
            chunk_index: 0,
            total_plaintext_len: 0,
            batch_limit: parallel_batch_limit(),
            pending_chunks: VecDeque::new(),
            buffer: Zeroizing::new(Vec::new()),
            buffer_pos: 0,
            final_seen: false,
            stream_failed: false,
            cancelled: false,
            cancel,
        })
    }

    fn read_next_batch(&mut self) -> io::Result<bool> {
        if self.cancel.load(Ordering::Relaxed) {
            self.cancelled = true;
            return Err(cancelled_io_error());
        }

        if self.final_seen {
            return Ok(false);
        }

        let tag_overhead = self.cipher.suite().tag_overhead();
        let max_ciphertext_size = CHUNK_SIZE + tag_overhead;

        let mut raw_chunks: Vec<(u64, Vec<u8>)> = Vec::with_capacity(self.batch_limit);
        let mut final_tag: Option<Vec<u8>> = None;

        while raw_chunks.len() < self.batch_limit {
            if self.cancel.load(Ordering::Relaxed) {
                self.cancelled = true;
                return Err(cancelled_io_error());
            }

            let frame_len = match self.reader.read_u32::<BigEndian>() {
                Ok(length) => length as usize,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    self.stream_failed = true;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Missing final record or truncated frame length",
                    ));
                }
                Err(error) => {
                    self.stream_failed = true;
                    return Err(error);
                }
            };

            if frame_len < tag_overhead || frame_len > max_ciphertext_size {
                self.stream_failed = true;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid encrypted frame length",
                ));
            }

            let mut ciphertext = vec![0u8; frame_len];
            if let Err(error) = self.reader.read_exact(&mut ciphertext) {
                self.stream_failed = true;
                return Err(error);
            }

            if frame_len == tag_overhead {
                final_tag = Some(ciphertext);
                break;
            }

            let expected_plaintext_len = frame_len - tag_overhead;
            let current_index = self.chunk_index;

            self.total_plaintext_len = self
                .total_plaintext_len
                .checked_add(expected_plaintext_len as u64)
                .ok_or_else(|| {
                    self.stream_failed = true;
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Plaintext stream length overflow",
                    )
                })?;

            self.chunk_index = self.chunk_index.checked_add(1).ok_or_else(|| {
                self.stream_failed = true;
                io::Error::new(io::ErrorKind::InvalidData, "Chunk counter overflow")
            })?;

            raw_chunks.push((current_index, ciphertext));
        }

        if !raw_chunks.is_empty() {
            let cipher = &self.cipher;
            let bundle_id = &self.bundle_id;
            let base_nonce_prefix = &self.base_nonce_prefix;
            let cancel = self.cancel;

            let decrypted: io::Result<Vec<Zeroizing<Vec<u8>>>> = raw_chunks
                .into_par_iter()
                .map(|(idx, ciphertext)| {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(cancelled_io_error());
                    }
                    cipher
                        .decrypt_chunk(bundle_id, base_nonce_prefix, idx, &ciphertext)
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Chunk authentication failed: data may be corrupted or tampered with",
                            )
                        })
                })
                .collect();

            match decrypted {
                Ok(plaintexts) => {
                    for plaintext in plaintexts {
                        self.pending_chunks.push_back(plaintext);
                    }
                }
                Err(error) => {
                    if self.cancel.load(Ordering::Relaxed) {
                        self.cancelled = true;
                    } else {
                        self.stream_failed = true;
                    }
                    return Err(error);
                }
            }
        }

        if let Some(final_ciphertext) = final_tag {
            if self.cancel.load(Ordering::Relaxed) {
                self.cancelled = true;
                return Err(cancelled_io_error());
            }

            if let Err(error) = self.cipher.verify_final_record(
                &self.bundle_id,
                &self.base_nonce_prefix,
                self.chunk_index,
                self.total_plaintext_len,
                &final_ciphertext,
            ) {
                self.stream_failed = true;
                return Err(error);
            }

            let mut trailing = [0u8; 1];
            match self.reader.read(&mut trailing) {
                Ok(0) => {}
                Ok(_) => {
                    self.stream_failed = true;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Unexpected data found after the final record",
                    ));
                }
                Err(error) => {
                    self.stream_failed = true;
                    return Err(error);
                }
            }

            self.final_seen = true;
        }

        Ok(!self.pending_chunks.is_empty())
    }
}

impl<R: Read> Read for DecryptReader<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }

        loop {
            if self.cancel.load(Ordering::Relaxed) {
                self.cancelled = true;
                return Err(cancelled_io_error());
            }

            if self.buffer_pos < self.buffer.len() {
                let available = self.buffer.len() - self.buffer_pos;
                let count = available.min(output.len());

                output[..count]
                    .copy_from_slice(&self.buffer[self.buffer_pos..self.buffer_pos + count]);

                self.buffer_pos += count;
                return Ok(count);
            }

            if let Some(next_chunk) = self.pending_chunks.pop_front() {
                // Dropping the replaced Zeroizing buffer wipes its plaintext bytes immediately.
                self.buffer = next_chunk;
                self.buffer_pos = 0;
                continue;
            }

            self.buffer = Zeroizing::new(Vec::new());
            self.buffer_pos = 0;

            if self.final_seen {
                return Ok(0);
            }

            if !self.read_next_batch()? {
                return Ok(0);
            }
        }
    }
}

/// Restores an archive into a private staging directory with cooperative
/// cancellation support, unified TAR policy enforcement, cross-process
/// hygiene locking, durable staged syncing, atomic no-clobber publication,
/// and classified failure causes.
pub fn restore_pipeline_classified_cancellable<R: Read>(
    share_file: R,
    cipher_suite: CipherSuite,
    master_key: &[u8],
    bundle_id: [u8; 16],
    base_nonce_prefix: [u8; 16],
    output_root: &Path,
    cancel: &AtomicBool,
) -> Result<RestoreOutcome, RestoreError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(RestoreError::Cancelled);
    }

    ensure_real_directory(output_root, "restoration output directory")
        .map_err(RestoreError::Destination)?;

    // Hold a shared directory coordination lock for the entire staging,
    // extraction, syncing, cleanup, and final rename lifecycle so concurrent
    // Hygiene runs cannot touch active staging directories.
    let _hygiene_lock = DirectoryHygieneLock::acquire_shared(output_root)
        .map_err(|error| RestoreError::Destination(io::Error::other(error.to_string())))?;

    let mut decrypt_stream = DecryptReader::new(
        share_file,
        cipher_suite,
        master_key,
        bundle_id,
        base_nonce_prefix,
        cancel,
    )
    .map_err(RestoreError::PayloadOrArchive)?;

    let (staging_path, final_path) =
        create_private_staging_dir(output_root).map_err(RestoreError::Destination)?;

    let unpack_result: io::Result<()> = (|| {
        {
            let mut archive = tar::Archive::new(&mut decrypt_stream);
            archive.set_overwrite(false);
            let mut validator = TarPolicyValidator::new();

            for entry_result in archive.entries()? {
                if cancel.load(Ordering::Relaxed) {
                    return Err(cancelled_io_error());
                }

                let mut entry = entry_result?;
                validator.validate_entry(&entry)?;

                if !entry.unpack_in(&staging_path)? {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Archive entry was rejected during safe extraction",
                    ));
                }
            }
        }

        io::copy(&mut decrypt_stream, &mut io::sink())?;

        if cancel.load(Ordering::Relaxed) {
            decrypt_stream.cancelled = true;
            return Err(cancelled_io_error());
        }

        if !decrypt_stream.final_seen {
            decrypt_stream.stream_failed = true;
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Share stream ended without an authenticated final record",
            ));
        }

        Ok(())
    })();

    if let Err(error) = unpack_result {
        let _ = remove_dir_no_symlinks(&staging_path);
        if decrypt_stream.cancelled || cancel.load(Ordering::Relaxed) {
            return Err(RestoreError::Cancelled);
        }
        if decrypt_stream.stream_failed {
            return Err(RestoreError::PayloadOrArchive(error));
        }
        if is_destination_io_error(&error) {
            return Err(RestoreError::Destination(error));
        }
        return Err(RestoreError::PayloadOrArchive(error));
    }

    if cancel.load(Ordering::Relaxed) {
        let _ = remove_dir_no_symlinks(&staging_path);
        return Err(RestoreError::Cancelled);
    }

    // Flush restored file contents and staged directories before publication
    // so sudden power loss cannot expose zero-length or missing files.
    let mut durability = match sync_tree_no_symlinks(&staging_path, cancel) {
        Ok(report) => report,
        Err(error) => {
            let _ = remove_dir_no_symlinks(&staging_path);
            if error.kind() == io::ErrorKind::Interrupted || cancel.load(Ordering::Relaxed) {
                return Err(RestoreError::Cancelled);
            }
            return Err(RestoreError::Destination(error));
        }
    };

    let publish_method = match publish_noclobber(&staging_path, &final_path) {
        Ok(method) => method,
        Err(error) => {
            let _ = remove_dir_no_symlinks(&staging_path);
            return Err(RestoreError::Destination(error));
        }
    };

    // Publication already succeeded; record parent directory durability outcome
    // without falsely reporting publication failure.
    match sync_directory(output_root) {
        Ok(status) => durability.record_dir(status),
        Err(error) => durability.record_error(format!("{}: {error}", output_root.display())),
    }

    let durability_warning = format_restore_notice(&final_path, &durability, publish_method);

    Ok(RestoreOutcome {
        path: final_path,
        publish_method,
        durability,
        durability_warning,
    })
}

/// Restores an archive into a private staging directory and classifies
/// whether any failure was caused by share/archive corruption or by the
/// destination filesystem.
pub fn restore_pipeline_classified<R: Read>(
    share_file: R,
    cipher_suite: CipherSuite,
    master_key: &[u8],
    bundle_id: [u8; 16],
    base_nonce_prefix: [u8; 16],
    output_root: &Path,
) -> Result<RestoreOutcome, RestoreError> {
    let never_cancel = AtomicBool::new(false);
    restore_pipeline_classified_cancellable(
        share_file,
        cipher_suite,
        master_key,
        bundle_id,
        base_nonce_prefix,
        output_root,
        &never_cancel,
    )
}

/// Restores an archive into a private staging directory.
pub fn restore_pipeline<R: Read>(
    share_file: R,
    cipher_suite: CipherSuite,
    master_key: &[u8],
    bundle_id: [u8; 16],
    base_nonce_prefix: [u8; 16],
    output_root: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    restore_pipeline_classified(
        share_file,
        cipher_suite,
        master_key,
        bundle_id,
        base_nonce_prefix,
        output_root,
    )
    .map(|outcome| outcome.path)
    .map_err(|err| Box::new(err) as Box<dyn std::error::Error>)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::ShareHeader;
    use crate::shares::reconstruct_key;
    use crate::split::split_directory;
    use std::fs;
    use std::io::Cursor;
    use std::time::Instant;
    use tempfile::tempdir;

    #[test]
    fn restore_reports_accurate_durability_status() {
        let temp = tempdir().unwrap();
        let src = temp.path().join("src");
        let dest = temp.path().join("dest");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::create_dir_all(&dest).unwrap();
        fs::write(src.join("nested").join("hello.txt"), b"durability check").unwrap();

        let mut s1 = Vec::new();
        let mut s2 = Vec::new();
        split_directory(
            &src,
            vec![&mut s1, &mut s2],
            2,
            2,
            CipherSuite::XChaCha20Poly1305,
        )
        .unwrap();

        let mut c1 = Cursor::new(s1.as_slice());
        let mut c2 = Cursor::new(s2.as_slice());
        let h1 = ShareHeader::read_from(&mut c1).unwrap();
        let h2 = ShareHeader::read_from(&mut c2).unwrap();
        let offset = c1.position() as usize;
        let master_key =
            reconstruct_key(&[&h1.ssss_share_data, &h2.ssss_share_data], 2, 32).unwrap();

        let outcome = restore_pipeline_classified(
            Cursor::new(&s1[offset..]),
            h1.cipher_suite,
            &master_key,
            h1.bundle_id,
            h1.base_nonce_prefix,
            &dest,
        )
        .unwrap();

        assert!(!outcome.durability.has_errors());
        assert_eq!(outcome.durability.files_synced, 1);

        if outcome.durability.is_fully_synced()
            && outcome.publish_method == PublishMethod::AtomicNoClobber
        {
            assert!(outcome.durability_warning.is_none());
        } else {
            assert!(outcome.durability_warning.is_some());
        }

        #[cfg(windows)]
        {
            assert!(outcome.durability.dirs_unsupported > 0);
            assert!(outcome.durability_warning.is_some());
        }
    }

    #[test]
    #[ignore = "Run explicitly to benchmark durability fsync overhead on local storage"]
    fn benchmark_restore_durability_overhead() {
        let temp = tempdir().unwrap();
        let src = temp.path().join("src_250");
        for dir_idx in 0..10 {
            let sub = src.join(format!("dir_{dir_idx:02}"));
            fs::create_dir_all(&sub).unwrap();
            for file_idx in 0..25 {
                fs::write(
                    sub.join(format!("file_{file_idx:02}.txt")),
                    vec![b'x'; 2048],
                )
                .unwrap();
            }
        }

        let mut s1 = Vec::new();
        let mut s2 = Vec::new();
        split_directory(
            &src,
            vec![&mut s1, &mut s2],
            2,
            2,
            CipherSuite::XChaCha20Poly1305,
        )
        .unwrap();

        let mut c1 = Cursor::new(s1.as_slice());
        let mut c2 = Cursor::new(s2.as_slice());
        let h1 = ShareHeader::read_from(&mut c1).unwrap();
        let h2 = ShareHeader::read_from(&mut c2).unwrap();
        let offset = c1.position() as usize;
        let master_key =
            reconstruct_key(&[&h1.ssss_share_data, &h2.ssss_share_data], 2, 32).unwrap();

        let payload = &s1[offset..];
        let dest_durable = temp.path().join("out_durable");
        fs::create_dir(&dest_durable).unwrap();

        let t0 = Instant::now();
        let restored = restore_pipeline_classified(
            Cursor::new(payload),
            h1.cipher_suite,
            &master_key,
            h1.bundle_id,
            h1.base_nonce_prefix,
            &dest_durable,
        )
        .unwrap()
        .path;
        let durable_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        let cancel = AtomicBool::new(false);
        sync_tree_no_symlinks(&restored, &cancel).unwrap();
        sync_directory(&dest_durable).unwrap();
        let sync_only_ms = t1.elapsed().as_secs_f64() * 1000.0;

        println!(
            "250 small files (10 dirs): full durable restore = {durable_ms:.1} ms, parallel tree+dir sync alone = {sync_only_ms:.1} ms"
        );
    }
}
