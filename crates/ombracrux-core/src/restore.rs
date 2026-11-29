use crate::crypto::{parallel_batch_limit, StreamCipher, CHUNK_SIZE};
use crate::format::CipherSuite;

use byteorder::{BigEndian, ReadBytesExt};
use rand::RngCore;
use rayon::prelude::*;

use std::collections::VecDeque;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Distinguishes recoverable share/payload corruption from unrecoverable
/// destination filesystem errors so multi-share failover only retries when
/// another share could succeed.
#[derive(Debug)]
pub enum RestoreError {
    PayloadOrArchive(io::Error),
    Destination(io::Error),
}

impl RestoreError {
    pub fn is_recoverable_with_another_share(&self) -> bool {
        matches!(self, RestoreError::PayloadOrArchive(_))
    }
}

impl fmt::Display for RestoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RestoreError::PayloadOrArchive(err) => write!(f, "{err}"),
            RestoreError::Destination(err) => write!(f, "Destination error: {err}"),
        }
    }
}

impl std::error::Error for RestoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RestoreError::PayloadOrArchive(err) | RestoreError::Destination(err) => Some(err),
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

struct DecryptReader<R: Read> {
    reader: R,
    cipher: StreamCipher,
    bundle_id: [u8; 16],
    base_nonce_prefix: [u8; 16],
    chunk_index: u64,
    total_plaintext_len: u64,
    batch_limit: usize,
    pending_chunks: VecDeque<Vec<u8>>,
    buffer: Vec<u8>,
    buffer_pos: usize,
    final_seen: bool,
    stream_failed: bool,
}

impl<R: Read> DecryptReader<R> {
    fn new(
        reader: R,
        cipher_suite: CipherSuite,
        master_key: &[u8],
        bundle_id: [u8; 16],
        base_nonce_prefix: [u8; 16],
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
            buffer: Vec::new(),
            buffer_pos: 0,
            final_seen: false,
            stream_failed: false,
        })
    }

    fn read_next_batch(&mut self) -> io::Result<bool> {
        if self.final_seen {
            return Ok(false);
        }

        let tag_overhead = self.cipher.suite().tag_overhead();
        let max_ciphertext_size = CHUNK_SIZE + tag_overhead;

        let mut raw_chunks: Vec<(u64, Vec<u8>)> = Vec::with_capacity(self.batch_limit);
        let mut final_tag: Option<Vec<u8>> = None;

        while raw_chunks.len() < self.batch_limit {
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

            // A frame containing only the authentication tag(s) represents the
            // dedicated final record. It is not a data chunk.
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

            let decrypted: io::Result<Vec<Vec<u8>>> = raw_chunks
                .into_par_iter()
                .map(|(idx, ciphertext)| {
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
                    self.stream_failed = true;
                    return Err(error);
                }
            }
        }

        if let Some(final_ciphertext) = final_tag {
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

            // The final record must be the last item in the share stream.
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

impl<R: Read> Read for DecryptReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }

        loop {
            if self.buffer_pos < self.buffer.len() {
                let available = self.buffer.len() - self.buffer_pos;
                let count = available.min(output.len());

                output[..count]
                    .copy_from_slice(&self.buffer[self.buffer_pos..self.buffer_pos + count]);

                self.buffer_pos += count;
                return Ok(count);
            }

            if let Some(next_chunk) = self.pending_chunks.pop_front() {
                self.buffer = next_chunk;
                self.buffer_pos = 0;
                continue;
            }

            self.buffer.clear();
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

fn create_private_staging_dir(output_root: &Path) -> io::Result<(PathBuf, PathBuf)> {
    let mut rng = rand::thread_rng();

    for _ in 0..32 {
        let mut random_bytes = [0u8; 16];
        rng.fill_bytes(&mut random_bytes);

        let suffix = random_bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join("");

        let staging_path = output_root.join(format!(".ombracrx-restore-{suffix}.tmp"));
        let final_path = output_root.join(format!("Ombracrux-Restored-{suffix}"));

        if final_path.exists() {
            continue;
        }

        let mut builder = fs::DirBuilder::new();

        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }

        match builder.create(&staging_path) {
            Ok(()) => return Ok((staging_path, final_path)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                continue;
            }
            Err(error) => return Err(error),
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "Could not create a unique restoration staging directory",
    ))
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
) -> Result<PathBuf, RestoreError> {
    if !output_root.is_dir() {
        return Err(RestoreError::Destination(io::Error::new(
            io::ErrorKind::InvalidInput,
            "The restoration output location must be an existing directory",
        )));
    }

    let mut decrypt_stream = DecryptReader::new(
        share_file,
        cipher_suite,
        master_key,
        bundle_id,
        base_nonce_prefix,
    )
    .map_err(RestoreError::PayloadOrArchive)?;

    let (staging_path, final_path) =
        create_private_staging_dir(output_root).map_err(RestoreError::Destination)?;

    let unpack_result: io::Result<()> = (|| {
        // The TAR reader may stop after the TAR end markers. The explicit
        // drain below is therefore required to authenticate the entire
        // encrypted stream, including its final record.
        {
            let mut archive = tar::Archive::new(&mut decrypt_stream);
            archive.unpack(&staging_path)?;
        }

        // Do not publish the staged files unless every chunk and the
        // authenticated final record have been read and validated.
        io::copy(&mut decrypt_stream, &mut io::sink())?;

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
        let _ = fs::remove_dir_all(&staging_path);
        if decrypt_stream.stream_failed {
            return Err(RestoreError::PayloadOrArchive(error));
        }
        if is_destination_io_error(&error) {
            return Err(RestoreError::Destination(error));
        }
        return Err(RestoreError::PayloadOrArchive(error));
    }

    // Both paths are inside output_root, so this is a same-filesystem
    // directory rename. The final path is unique and is checked before use.
    if final_path.exists() {
        let _ = fs::remove_dir_all(&staging_path);

        return Err(RestoreError::Destination(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Restoration destination already exists",
        )));
    }

    if let Err(error) = fs::rename(&staging_path, &final_path) {
        let _ = fs::remove_dir_all(&staging_path);
        return Err(RestoreError::Destination(error));
    }

    Ok(final_path)
}

/// Restores an archive into a private staging directory.
///
/// `output_root` is the existing folder selected by the user. The
/// fully authenticated result is published as a new child directory.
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
    .map_err(|err| Box::new(err) as Box<dyn std::error::Error>)
}
