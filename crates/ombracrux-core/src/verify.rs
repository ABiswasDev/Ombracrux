use crate::crypto::{parallel_batch_limit, StreamCipher, CHUNK_SIZE};
use crate::format::CipherSuite;
use byteorder::{BigEndian, ReadBytesExt};
use rayon::prelude::*;
use std::collections::VecDeque;
use std::io::{self, Read};
use std::path::Component;
use std::sync::atomic::{AtomicBool, Ordering};
use tar::Archive;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub files_verified: u64,
    pub dirs_verified: u64,
    pub plaintext_bytes_verified: u64,
    pub chunks_verified: u64,
}

fn cancelled_io_error() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user")
}

struct AuthenticatedVerifyReader<'a, R: Read> {
    inner: R,
    cipher: StreamCipher,
    bundle_id: [u8; 16],
    base_nonce_prefix: [u8; 16],
    chunk_index: u64,
    total_plaintext_len: u64,
    batch_limit: usize,
    pending_chunks: VecDeque<Vec<u8>>,
    buffer: Vec<u8>,
    cursor: usize,
    seen_final: bool,
    cancel: &'a AtomicBool,
}

impl<'a, R: Read> AuthenticatedVerifyReader<'a, R> {
    fn new(
        inner: R,
        cipher_suite: CipherSuite,
        master_key: &[u8],
        bundle_id: [u8; 16],
        base_nonce_prefix: [u8; 16],
        cancel: &'a AtomicBool,
    ) -> io::Result<Self> {
        let cipher = StreamCipher::new(cipher_suite, master_key)?;

        Ok(Self {
            inner,
            cipher,
            bundle_id,
            base_nonce_prefix,
            chunk_index: 0,
            total_plaintext_len: 0,
            batch_limit: parallel_batch_limit(),
            pending_chunks: VecDeque::new(),
            buffer: Vec::new(),
            cursor: 0,
            seen_final: false,
            cancel,
        })
    }

    fn read_next_authenticated_batch(&mut self) -> io::Result<bool> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(cancelled_io_error());
        }

        if self.seen_final {
            return Ok(false);
        }

        let tag_overhead = self.cipher.suite().tag_overhead();
        let mut raw_chunks: Vec<(u64, Vec<u8>)> = Vec::with_capacity(self.batch_limit);
        let mut final_tag: Option<Vec<u8>> = None;

        while raw_chunks.len() < self.batch_limit {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(cancelled_io_error());
            }

            let frame_len = match self.inner.read_u32::<BigEndian>() {
                Ok(len) => len as usize,
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Truncated share stream: missing authenticated final record",
                    ));
                }
                Err(err) => return Err(err),
            };

            if frame_len == tag_overhead {
                let mut tag_buf = vec![0u8; tag_overhead];
                self.inner.read_exact(&mut tag_buf)?;
                final_tag = Some(tag_buf);
                break;
            }

            if frame_len < tag_overhead || frame_len > CHUNK_SIZE + tag_overhead {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid encrypted frame size in share stream",
                ));
            }

            let mut ciphertext = vec![0u8; frame_len];
            self.inner.read_exact(&mut ciphertext)?;

            let expected_plaintext_len = frame_len - tag_overhead;
            let current_index = self.chunk_index;

            self.total_plaintext_len = self
                .total_plaintext_len
                .checked_add(expected_plaintext_len as u64)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Plaintext stream size overflow")
                })?;

            self.chunk_index = self.chunk_index.checked_add(1).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Chunk counter overflow")
            })?;

            raw_chunks.push((current_index, ciphertext));
        }

        if !raw_chunks.is_empty() {
            let cipher = &self.cipher;
            let bundle_id = &self.bundle_id;
            let base_nonce_prefix = &self.base_nonce_prefix;
            let cancel = self.cancel;

            let decrypted: io::Result<Vec<Vec<u8>>> = raw_chunks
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
                                format!(
                                    "Chunk {idx} failed {} authentication",
                                    cipher.suite().display_name()
                                ),
                            )
                        })
                })
                .collect();

            for plaintext in decrypted? {
                self.pending_chunks.push_back(plaintext);
            }
        }

        if let Some(tag_buf) = final_tag {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(cancelled_io_error());
            }

            self.cipher
                .verify_final_record(
                    &self.bundle_id,
                    &self.base_nonce_prefix,
                    self.chunk_index,
                    self.total_plaintext_len,
                    &tag_buf,
                )
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Final-record authentication failed during verification",
                    )
                })?;

            let mut extra = [0u8; 1];
            if self.inner.read(&mut extra)? != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Unexpected trailing bytes after final authenticated record",
                ));
            }

            self.seen_final = true;
        }

        Ok(!self.pending_chunks.is_empty())
    }
}

impl<R: Read> Read for AuthenticatedVerifyReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }

        loop {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(cancelled_io_error());
            }

            if self.cursor < self.buffer.len() {
                let available = self.buffer.len() - self.cursor;
                let to_copy = available.min(out.len());
                out[..to_copy].copy_from_slice(&self.buffer[self.cursor..self.cursor + to_copy]);
                self.cursor += to_copy;
                return Ok(to_copy);
            }

            if let Some(next_chunk) = self.pending_chunks.pop_front() {
                self.buffer = next_chunk;
                self.cursor = 0;
                continue;
            }

            self.buffer.clear();
            self.cursor = 0;

            if self.seen_final {
                return Ok(0);
            }

            if !self.read_next_authenticated_batch()? {
                return Ok(0);
            }
        }
    }
}

fn validate_tar_entry_path(path: &std::path::Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Archive contains an empty entry path",
        ));
    }

    for component in path.components() {
        match component {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Unsafe archive entry path detected: {}", path.display()),
                ));
            }
        }
    }

    Ok(())
}

/// Streams and authenticates an encrypted share payload completely in memory
/// with cooperative cancellation support.
pub fn verify_payload_stream_cancellable<R: Read>(
    reader: R,
    cipher_suite: CipherSuite,
    master_key: &[u8],
    bundle_id: [u8; 16],
    base_nonce_prefix: [u8; 16],
    cancel: &AtomicBool,
) -> Result<VerifyReport, Box<dyn std::error::Error>> {
    if cancel.load(Ordering::Relaxed) {
        return Err(cancelled_io_error().into());
    }

    let mut auth_reader = AuthenticatedVerifyReader::new(
        reader,
        cipher_suite,
        master_key,
        bundle_id,
        base_nonce_prefix,
        cancel,
    )?;

    let mut files_verified = 0u64;
    let mut dirs_verified = 0u64;
    let mut plaintext_bytes_verified = 0u64;

    {
        let mut archive = Archive::new(&mut auth_reader);
        let entries = archive.entries()?;

        for entry_result in entries {
            if cancel.load(Ordering::Relaxed) {
                return Err(cancelled_io_error().into());
            }

            let mut entry = entry_result?;
            let path = entry.path()?.into_owned();
            validate_tar_entry_path(&path)?;

            let entry_type = entry.header().entry_type();
            if entry_type.is_dir() {
                dirs_verified = dirs_verified.saturating_add(1);
            } else if entry_type.is_file() {
                files_verified = files_verified.saturating_add(1);
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Unsupported TAR entry type in archive: {}", path.display()),
                )
                .into());
            }

            let copied = io::copy(&mut entry, &mut io::sink())?;
            plaintext_bytes_verified = plaintext_bytes_verified.saturating_add(copied);
        }
    }

    io::copy(&mut auth_reader, &mut io::sink())?;

    if cancel.load(Ordering::Relaxed) {
        return Err(cancelled_io_error().into());
    }

    if !auth_reader.seen_final {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Share stream ended without an authenticated final record",
        )
        .into());
    }

    Ok(VerifyReport {
        files_verified,
        dirs_verified,
        plaintext_bytes_verified,
        chunks_verified: auth_reader.chunk_index,
    })
}

/// Streams and authenticates an encrypted share payload completely in memory,
/// validating every AEAD chunk, TAR entry header, and final EOF tag without
/// writing any files to disk.
pub fn verify_payload_stream<R: Read>(
    reader: R,
    cipher_suite: CipherSuite,
    master_key: &[u8],
    bundle_id: [u8; 16],
    base_nonce_prefix: [u8; 16],
) -> Result<VerifyReport, Box<dyn std::error::Error>> {
    let never_cancel = AtomicBool::new(false);
    verify_payload_stream_cancellable(
        reader,
        cipher_suite,
        master_key,
        bundle_id,
        base_nonce_prefix,
        &never_cancel,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::ArchiveMessage;
    use crate::crypto::encrypt_pipeline;
    use crate::format::ShareHeader;
    use crate::shares::reconstruct_key;
    use crate::split::split_directory;
    use byteorder::WriteBytesExt;
    use std::fs;
    use std::io::Cursor;
    use std::sync::mpsc::sync_channel;
    use tempfile::tempdir;

    const ALL_SUITES: [CipherSuite; 3] = [
        CipherSuite::XChaCha20Poly1305,
        CipherSuite::Aes256GcmSiv,
        CipherSuite::CascadedXChaChaAes256GcmSiv,
    ];

    #[test]
    fn dry_run_verify_validates_stream_without_writing_to_disk() {
        let temp = tempdir().unwrap();
        let sub = temp.path().join("nested");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("one.txt"), vec![b'a'; 1200]).unwrap();
        fs::write(temp.path().join("two.txt"), vec![b'b'; 2800]).unwrap();

        for suite in ALL_SUITES {
            let mut buffers: Vec<Vec<u8>> = (0..3).map(|_| Vec::new()).collect();
            let writers: Vec<&mut Vec<u8>> = buffers.iter_mut().collect();
            split_directory(temp.path(), writers, 2, 3, suite).unwrap();

            let mut c0 = Cursor::new(&buffers[0]);
            let mut c1 = Cursor::new(&buffers[1]);
            let h0 = ShareHeader::read_from(&mut c0).unwrap();
            let h1 = ShareHeader::read_from(&mut c1).unwrap();
            assert_eq!(h0.cipher_suite, suite);
            assert_eq!(h1.cipher_suite, suite);

            let key = reconstruct_key(
                &[h0.ssss_share_data.clone(), h1.ssss_share_data.clone()],
                2,
                suite.master_key_len(),
            )
            .unwrap();
            h0.verify_auth(&key).unwrap();
            h1.verify_auth(&key).unwrap();

            let report = verify_payload_stream(
                &mut c0,
                h0.cipher_suite,
                &key,
                h0.bundle_id,
                h0.base_nonce_prefix,
            )
            .unwrap();

            assert_eq!(report.files_verified, 2);
            assert_eq!(report.dirs_verified, 1);
            assert_eq!(report.plaintext_bytes_verified, 4000);
            assert!(report.chunks_verified >= 1);
        }
    }

    #[test]
    fn dry_run_verify_stops_when_cancelled() {
        let temp = tempdir().unwrap();
        fs::write(temp.path().join("file.txt"), b"cancel test payload").unwrap();

        let mut buffers: Vec<Vec<u8>> = (0..2).map(|_| Vec::new()).collect();
        let writers: Vec<&mut Vec<u8>> = buffers.iter_mut().collect();
        split_directory(temp.path(), writers, 2, 2, CipherSuite::XChaCha20Poly1305).unwrap();

        let mut c0 = Cursor::new(&buffers[0]);
        let mut c1 = Cursor::new(&buffers[1]);
        let h0 = ShareHeader::read_from(&mut c0).unwrap();
        let h1 = ShareHeader::read_from(&mut c1).unwrap();
        let key = reconstruct_key(
            &[h0.ssss_share_data.clone(), h1.ssss_share_data.clone()],
            2,
            32,
        )
        .unwrap();

        let cancel = AtomicBool::new(true);
        let err = verify_payload_stream_cancellable(
            &mut c0,
            h0.cipher_suite,
            &key,
            h0.bundle_id,
            h0.base_nonce_prefix,
            &cancel,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("cancelled"));
    }

    #[test]
    fn dry_run_verify_rejects_corrupted_payload_byte() {
        let temp = tempdir().unwrap();
        fs::write(temp.path().join("file.txt"), b"important data").unwrap();

        for suite in ALL_SUITES {
            let mut buffers: Vec<Vec<u8>> = (0..2).map(|_| Vec::new()).collect();
            let writers: Vec<&mut Vec<u8>> = buffers.iter_mut().collect();
            split_directory(temp.path(), writers, 2, 2, suite).unwrap();

            let last_idx = buffers[0].len() - 5;
            buffers[0][last_idx] ^= 0xFF;

            let mut c0 = Cursor::new(&buffers[0]);
            let mut c1 = Cursor::new(&buffers[1]);
            let h0 = ShareHeader::read_from(&mut c0).unwrap();
            let h1 = ShareHeader::read_from(&mut c1).unwrap();

            let key = reconstruct_key(
                &[h0.ssss_share_data.clone(), h1.ssss_share_data.clone()],
                2,
                suite.master_key_len(),
            )
            .unwrap();

            assert!(verify_payload_stream(
                &mut c0,
                h0.cipher_suite,
                &key,
                h0.bundle_id,
                h0.base_nonce_prefix
            )
            .is_err());
        }
    }

    #[test]
    fn dry_run_verify_rejects_trailing_bytes_after_final_record() {
        let temp = tempdir().unwrap();
        fs::write(temp.path().join("file.txt"), b"authenticated payload").unwrap();

        for suite in ALL_SUITES {
            let mut buffers: Vec<Vec<u8>> = (0..2).map(|_| Vec::new()).collect();
            let writers: Vec<&mut Vec<u8>> = buffers.iter_mut().collect();
            split_directory(temp.path(), writers, 2, 2, suite).unwrap();

            buffers[0].push(0x99);

            let mut c0 = Cursor::new(&buffers[0]);
            let mut c1 = Cursor::new(&buffers[1]);
            let h0 = ShareHeader::read_from(&mut c0).unwrap();
            let h1 = ShareHeader::read_from(&mut c1).unwrap();

            let key = reconstruct_key(
                &[h0.ssss_share_data.clone(), h1.ssss_share_data.clone()],
                2,
                suite.master_key_len(),
            )
            .unwrap();

            let err = verify_payload_stream(
                &mut c0,
                h0.cipher_suite,
                &key,
                h0.bundle_id,
                h0.base_nonce_prefix,
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("trailing bytes"));
        }
    }

    #[test]
    fn dry_run_verify_rejects_truncated_share_stream() {
        let temp = tempdir().unwrap();
        fs::write(temp.path().join("file.txt"), b"authenticated payload").unwrap();

        for suite in ALL_SUITES {
            let mut buffers: Vec<Vec<u8>> = (0..2).map(|_| Vec::new()).collect();
            let writers: Vec<&mut Vec<u8>> = buffers.iter_mut().collect();
            split_directory(temp.path(), writers, 2, 2, suite).unwrap();

            let final_frame_bytes = 4 + suite.tag_overhead();
            let truncated_len = buffers[0].len() - final_frame_bytes;
            buffers[0].truncate(truncated_len);

            let mut c0 = Cursor::new(&buffers[0]);
            let mut c1 = Cursor::new(&buffers[1]);
            let h0 = ShareHeader::read_from(&mut c0).unwrap();
            let h1 = ShareHeader::read_from(&mut c1).unwrap();

            let key = reconstruct_key(
                &[h0.ssss_share_data.clone(), h1.ssss_share_data.clone()],
                2,
                suite.master_key_len(),
            )
            .unwrap();

            let err = verify_payload_stream(
                &mut c0,
                h0.cipher_suite,
                &key,
                h0.bundle_id,
                h0.base_nonce_prefix,
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("missing authenticated final record"));
        }
    }

    #[test]
    fn dry_run_verify_rejects_malformed_frame_lengths() {
        let bundle_id = [0x22u8; 16];
        let nonce_prefix = [0x33u8; 16];

        for suite in ALL_SUITES {
            let key = vec![0x11u8; suite.master_key_len()];
            let tag_overhead = suite.tag_overhead();

            let small_len = tag_overhead - 1;
            let mut undersized_stream = Vec::new();
            undersized_stream
                .write_u32::<BigEndian>(small_len as u32)
                .unwrap();
            undersized_stream.extend_from_slice(&vec![0u8; small_len]);

            let err_small = verify_payload_stream(
                Cursor::new(&undersized_stream),
                suite,
                &key,
                bundle_id,
                nonce_prefix,
            )
            .unwrap_err()
            .to_string();
            assert!(err_small.contains("Invalid encrypted frame size"));

            let mut oversized_stream = Vec::new();
            oversized_stream
                .write_u32::<BigEndian>((CHUNK_SIZE + tag_overhead + 1) as u32)
                .unwrap();

            let err_large = verify_payload_stream(
                Cursor::new(&oversized_stream),
                suite,
                &key,
                bundle_id,
                nonce_prefix,
            )
            .unwrap_err()
            .to_string();
            assert!(err_large.contains("Invalid encrypted frame size"));
        }
    }

    #[test]
    fn dry_run_verify_rejects_path_traversal_and_symlink_tar_entries() {
        let suite = CipherSuite::XChaCha20Poly1305;
        let key = [0x44u8; 32];
        let bundle_id = [0x55u8; 16];
        let nonce_prefix = [0x66u8; 16];

        let mut traversal_tar = Vec::new();
        let mut bad_header = tar::Header::new_gnu();
        bad_header.set_size(0);
        bad_header.set_entry_type(tar::EntryType::Regular);
        bad_header.set_mode(0o644);
        bad_header.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"../escape.txt");
        bad_header.set_cksum();
        traversal_tar.extend_from_slice(bad_header.as_bytes());
        traversal_tar.extend_from_slice(&[0u8; 1024]);

        let (tx1, rx1) = sync_channel(2);
        tx1.send(ArchiveMessage::Chunk(traversal_tar)).unwrap();
        tx1.send(ArchiveMessage::End).unwrap();
        drop(tx1);

        let mut encrypted_traversal = Vec::new();
        encrypt_pipeline(
            rx1,
            vec![&mut encrypted_traversal],
            suite,
            &key,
            bundle_id,
            nonce_prefix,
        )
        .unwrap();

        let err_traversal = verify_payload_stream(
            Cursor::new(&encrypted_traversal),
            suite,
            &key,
            bundle_id,
            nonce_prefix,
        )
        .unwrap_err()
        .to_string();
        assert!(err_traversal.contains("Unsafe archive entry path"));

        let mut symlink_tar = Vec::new();
        let mut sym_header = tar::Header::new_gnu();
        sym_header.set_path("injected_symlink").unwrap();
        sym_header.set_size(0);
        sym_header.set_entry_type(tar::EntryType::Symlink);
        sym_header.set_mode(0o777);
        sym_header.set_cksum();
        symlink_tar.extend_from_slice(sym_header.as_bytes());
        symlink_tar.extend_from_slice(&[0u8; 1024]);

        let (tx2, rx2) = sync_channel(2);
        tx2.send(ArchiveMessage::Chunk(symlink_tar)).unwrap();
        tx2.send(ArchiveMessage::End).unwrap();
        drop(tx2);

        let mut encrypted_symlink = Vec::new();
        encrypt_pipeline(
            rx2,
            vec![&mut encrypted_symlink],
            suite,
            &key,
            bundle_id,
            nonce_prefix,
        )
        .unwrap();

        let err_symlink = verify_payload_stream(
            Cursor::new(&encrypted_symlink),
            suite,
            &key,
            bundle_id,
            nonce_prefix,
        )
        .unwrap_err()
        .to_string();
        assert!(err_symlink.contains("Unsupported TAR entry type"));
    }
}
