use crate::archive::ArchiveMessage;
use crate::format::{CipherSuite, FORMAT_VERSION};

use aes_gcm_siv::{Aes256GcmSiv, Nonce as AesNonce};
use byteorder::{BigEndian, WriteBytesExt};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rayon::prelude::*;
use zeroize::Zeroizing;

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

pub const CHUNK_SIZE: usize = 1024 * 1024;
pub const MAX_PARALLEL_BATCH_CHUNKS: usize = 8;

const LAYER_SINGLE: u8 = 0x00;
const LAYER_CASCADE_INNER: u8 = 0x01;
const LAYER_CASCADE_OUTER: u8 = 0x02;

pub fn parallel_batch_limit() -> usize {
    rayon::current_num_threads().clamp(2, MAX_PARALLEL_BATCH_CHUNKS)
}

fn cancelled_io_error() -> io::Error {
    io::Error::other("Operation cancelled by user")
}

fn derive_xchacha_nonce(prefix: &[u8; 16], chunk_index: u64) -> XNonce {
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes[..16].copy_from_slice(prefix);
    nonce_bytes[16..].copy_from_slice(&chunk_index.to_be_bytes());

    *XNonce::from_slice(&nonce_bytes)
}

fn derive_aes_gcm_siv_nonce(prefix: &[u8; 16], chunk_index: u64) -> AesNonce {
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[..4].copy_from_slice(&prefix[..4]);
    nonce_bytes[4..].copy_from_slice(&chunk_index.to_be_bytes());

    *AesNonce::from_slice(&nonce_bytes)
}

/// Authenticated data layout (41 bytes):
/// version(2) | cipher_suite(1) | layer_id(1) | bundle_id(16)
/// | chunk_index(8) | plaintext_len(4) | total_plaintext_len(8) | is_final(1)
fn construct_aad(
    cipher_suite: CipherSuite,
    layer_id: u8,
    bundle_id: &[u8; 16],
    chunk_index: u64,
    plaintext_len: u32,
    total_plaintext_len: u64,
    is_final: bool,
) -> [u8; 41] {
    let mut aad = [0u8; 41];
    aad[0..2].copy_from_slice(&FORMAT_VERSION.to_be_bytes());
    aad[2] = cipher_suite.id();
    aad[3] = layer_id;
    aad[4..20].copy_from_slice(bundle_id);
    aad[20..28].copy_from_slice(&chunk_index.to_be_bytes());
    aad[28..32].copy_from_slice(&plaintext_len.to_be_bytes());
    aad[32..40].copy_from_slice(&total_plaintext_len.to_be_bytes());
    aad[40] = u8::from(is_final);
    aad
}

enum CipherBackend {
    XChaCha20Poly1305(Box<XChaCha20Poly1305>),
    Aes256GcmSiv(Box<Aes256GcmSiv>),
    Cascaded {
        inner_aes: Box<Aes256GcmSiv>,
        outer_xchacha: Box<XChaCha20Poly1305>,
    },
}

/// Unified AEAD streaming cipher shared by encryption, verification, and restoration.
pub struct StreamCipher {
    suite: CipherSuite,
    backend: CipherBackend,
}

impl StreamCipher {
    pub fn new(suite: CipherSuite, master_key: &[u8]) -> io::Result<Self> {
        if master_key.len() != suite.master_key_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Invalid master key length for {}: expected {} bytes, got {}",
                    suite.display_name(),
                    suite.master_key_len(),
                    master_key.len()
                ),
            ));
        }

        let backend = match suite {
            CipherSuite::XChaCha20Poly1305 => {
                let cipher = XChaCha20Poly1305::new_from_slice(master_key).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "Invalid XChaCha20 key")
                })?;
                CipherBackend::XChaCha20Poly1305(Box::new(cipher))
            }
            CipherSuite::Aes256GcmSiv => {
                let cipher = Aes256GcmSiv::new_from_slice(master_key).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "Invalid AES-256-GCM-SIV key")
                })?;
                CipherBackend::Aes256GcmSiv(Box::new(cipher))
            }
            CipherSuite::CascadedXChaChaAes256GcmSiv => {
                let inner_aes = Aes256GcmSiv::new_from_slice(&master_key[..32]).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Invalid inner AES-256-GCM-SIV key",
                    )
                })?;
                let outer_xchacha = XChaCha20Poly1305::new_from_slice(&master_key[32..64])
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "Invalid outer XChaCha20 key")
                    })?;
                CipherBackend::Cascaded {
                    inner_aes: Box::new(inner_aes),
                    outer_xchacha: Box::new(outer_xchacha),
                }
            }
        };

        Ok(Self { suite, backend })
    }

    pub const fn suite(&self) -> CipherSuite {
        self.suite
    }

    pub fn encrypt_chunk(
        &self,
        bundle_id: &[u8; 16],
        base_nonce_prefix: &[u8; 16],
        chunk_index: u64,
        plaintext: &[u8],
    ) -> io::Result<Vec<u8>> {
        if plaintext.is_empty() || plaintext.len() > CHUNK_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid plaintext chunk size",
            ));
        }

        let plaintext_len = u32::try_from(plaintext.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Chunk length overflow"))?;

        let ciphertext = self.seal_record(
            bundle_id,
            base_nonce_prefix,
            chunk_index,
            plaintext_len,
            0,
            false,
            plaintext,
        )?;

        let expected_len = plaintext.len() + self.suite.tag_overhead();
        if ciphertext.len() != expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unexpected encrypted chunk size",
            ));
        }

        Ok(ciphertext)
    }

    pub fn decrypt_chunk(
        &self,
        bundle_id: &[u8; 16],
        base_nonce_prefix: &[u8; 16],
        chunk_index: u64,
        ciphertext: &[u8],
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        let tag_overhead = self.suite.tag_overhead();
        if ciphertext.len() <= tag_overhead || ciphertext.len() > CHUNK_SIZE + tag_overhead {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid encrypted chunk frame length",
            ));
        }

        let expected_plaintext_len = ciphertext.len() - tag_overhead;
        let plaintext_len = u32::try_from(expected_plaintext_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Chunk length overflow"))?;

        let plaintext = self.open_record(
            bundle_id,
            base_nonce_prefix,
            chunk_index,
            plaintext_len,
            0,
            false,
            ciphertext,
        )?;

        if plaintext.len() != expected_plaintext_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Decrypted chunk size mismatch",
            ));
        }

        Ok(plaintext)
    }

    pub fn encrypt_final_record(
        &self,
        bundle_id: &[u8; 16],
        base_nonce_prefix: &[u8; 16],
        total_chunks: u64,
        total_plaintext_len: u64,
    ) -> io::Result<Vec<u8>> {
        let final_ciphertext = self.seal_record(
            bundle_id,
            base_nonce_prefix,
            total_chunks,
            0,
            total_plaintext_len,
            true,
            &[],
        )?;

        if final_ciphertext.len() != self.suite.tag_overhead() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unexpected final-record size",
            ));
        }

        Ok(final_ciphertext)
    }

    pub fn verify_final_record(
        &self,
        bundle_id: &[u8; 16],
        base_nonce_prefix: &[u8; 16],
        total_chunks: u64,
        total_plaintext_len: u64,
        ciphertext: &[u8],
    ) -> io::Result<()> {
        if ciphertext.len() != self.suite.tag_overhead() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Incomplete or malformed final authentication tag",
            ));
        }

        let plaintext = self.open_record(
            bundle_id,
            base_nonce_prefix,
            total_chunks,
            0,
            total_plaintext_len,
            true,
            ciphertext,
        )?;

        if !plaintext.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Final authentication record contained unexpected payload bytes",
            ));
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_record(
        &self,
        bundle_id: &[u8; 16],
        base_nonce_prefix: &[u8; 16],
        chunk_index: u64,
        plaintext_len: u32,
        total_plaintext_len: u64,
        is_final: bool,
        plaintext: &[u8],
    ) -> io::Result<Vec<u8>> {
        match &self.backend {
            CipherBackend::XChaCha20Poly1305(cipher) => {
                let aad = construct_aad(
                    self.suite,
                    LAYER_SINGLE,
                    bundle_id,
                    chunk_index,
                    plaintext_len,
                    total_plaintext_len,
                    is_final,
                );
                let nonce = derive_xchacha_nonce(base_nonce_prefix, chunk_index);
                cipher
                    .encrypt(
                        &nonce,
                        Payload {
                            msg: plaintext,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "XChaCha20 encryption failed")
                    })
            }
            CipherBackend::Aes256GcmSiv(cipher) => {
                let aad = construct_aad(
                    self.suite,
                    LAYER_SINGLE,
                    bundle_id,
                    chunk_index,
                    plaintext_len,
                    total_plaintext_len,
                    is_final,
                );
                let nonce = derive_aes_gcm_siv_nonce(base_nonce_prefix, chunk_index);
                cipher
                    .encrypt(
                        &nonce,
                        Payload {
                            msg: plaintext,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "AES-256-GCM-SIV encryption failed",
                        )
                    })
            }
            CipherBackend::Cascaded {
                inner_aes,
                outer_xchacha,
            } => {
                let inner_aad = construct_aad(
                    self.suite,
                    LAYER_CASCADE_INNER,
                    bundle_id,
                    chunk_index,
                    plaintext_len,
                    total_plaintext_len,
                    is_final,
                );
                let inner_nonce = derive_aes_gcm_siv_nonce(base_nonce_prefix, chunk_index);
                let inner_ct = Zeroizing::new(
                    inner_aes
                        .encrypt(
                            &inner_nonce,
                            Payload {
                                msg: plaintext,
                                aad: &inner_aad,
                            },
                        )
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Cascaded inner AES-256-GCM-SIV encryption failed",
                            )
                        })?,
                );

                let outer_aad = construct_aad(
                    self.suite,
                    LAYER_CASCADE_OUTER,
                    bundle_id,
                    chunk_index,
                    plaintext_len,
                    total_plaintext_len,
                    is_final,
                );
                let outer_nonce = derive_xchacha_nonce(base_nonce_prefix, chunk_index);
                outer_xchacha
                    .encrypt(
                        &outer_nonce,
                        Payload {
                            msg: &inner_ct,
                            aad: &outer_aad,
                        },
                    )
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Cascaded outer XChaCha20 encryption failed",
                        )
                    })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open_record(
        &self,
        bundle_id: &[u8; 16],
        base_nonce_prefix: &[u8; 16],
        chunk_index: u64,
        plaintext_len: u32,
        total_plaintext_len: u64,
        is_final: bool,
        ciphertext: &[u8],
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        match &self.backend {
            CipherBackend::XChaCha20Poly1305(cipher) => {
                let aad = construct_aad(
                    self.suite,
                    LAYER_SINGLE,
                    bundle_id,
                    chunk_index,
                    plaintext_len,
                    total_plaintext_len,
                    is_final,
                );
                let nonce = derive_xchacha_nonce(base_nonce_prefix, chunk_index);
                cipher
                    .decrypt(
                        &nonce,
                        Payload {
                            msg: ciphertext,
                            aad: &aad,
                        },
                    )
                    .map(Zeroizing::new)
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "XChaCha20-Poly1305 authentication failed",
                        )
                    })
            }
            CipherBackend::Aes256GcmSiv(cipher) => {
                let aad = construct_aad(
                    self.suite,
                    LAYER_SINGLE,
                    bundle_id,
                    chunk_index,
                    plaintext_len,
                    total_plaintext_len,
                    is_final,
                );
                let nonce = derive_aes_gcm_siv_nonce(base_nonce_prefix, chunk_index);
                cipher
                    .decrypt(
                        &nonce,
                        Payload {
                            msg: ciphertext,
                            aad: &aad,
                        },
                    )
                    .map(Zeroizing::new)
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "AES-256-GCM-SIV authentication failed",
                        )
                    })
            }
            CipherBackend::Cascaded {
                inner_aes,
                outer_xchacha,
            } => {
                let outer_aad = construct_aad(
                    self.suite,
                    LAYER_CASCADE_OUTER,
                    bundle_id,
                    chunk_index,
                    plaintext_len,
                    total_plaintext_len,
                    is_final,
                );
                let outer_nonce = derive_xchacha_nonce(base_nonce_prefix, chunk_index);
                let inner_ct = Zeroizing::new(
                    outer_xchacha
                        .decrypt(
                            &outer_nonce,
                            Payload {
                                msg: ciphertext,
                                aad: &outer_aad,
                            },
                        )
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Cascaded outer XChaCha20-Poly1305 authentication failed",
                            )
                        })?,
                );

                let inner_aad = construct_aad(
                    self.suite,
                    LAYER_CASCADE_INNER,
                    bundle_id,
                    chunk_index,
                    plaintext_len,
                    total_plaintext_len,
                    is_final,
                );
                let inner_nonce = derive_aes_gcm_siv_nonce(base_nonce_prefix, chunk_index);
                inner_aes
                    .decrypt(
                        &inner_nonce,
                        Payload {
                            msg: &inner_ct,
                            aad: &inner_aad,
                        },
                    )
                    .map(Zeroizing::new)
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Cascaded inner AES-256-GCM-SIV authentication failed",
                        )
                    })
            }
        }
    }
}

fn write_frame<W: Write>(
    output_shares: &mut [W],
    ciphertext: &[u8],
    cancel: &AtomicBool,
) -> io::Result<()> {
    let length = u32::try_from(ciphertext.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Encrypted frame is too large"))?;

    for file in output_shares.iter_mut() {
        if cancel.load(Ordering::Acquire) {
            return Err(cancelled_io_error());
        }
        file.write_u32::<BigEndian>(length)?;
        file.write_all(ciphertext)?;
    }

    Ok(())
}

fn flush_encrypted_batch<W: Write>(
    pending: &mut Vec<(u64, Zeroizing<Vec<u8>>)>,
    cipher: &StreamCipher,
    bundle_id: &[u8; 16],
    base_nonce_prefix: &[u8; 16],
    output_shares: &mut [W],
    cancel: &AtomicBool,
) -> io::Result<()> {
    if cancel.load(Ordering::Acquire) {
        pending.clear();
        return Err(cancelled_io_error());
    }

    if pending.is_empty() {
        return Ok(());
    }

    let batch = std::mem::take(pending);
    let encrypted_frames: io::Result<Vec<Vec<u8>>> = batch
        .into_par_iter()
        .map(|(chunk_idx, plaintext)| {
            if cancel.load(Ordering::Acquire) {
                return Err(cancelled_io_error());
            }
            cipher.encrypt_chunk(bundle_id, base_nonce_prefix, chunk_idx, &plaintext)
        })
        .collect();

    for ciphertext in encrypted_frames? {
        if cancel.load(Ordering::Acquire) {
            return Err(cancelled_io_error());
        }
        write_frame(output_shares, &ciphertext, cancel)?;
    }

    Ok(())
}

/// Encrypts the bounded archive stream across CPU cores in ordered batches
/// with cooperative cancellation support.
pub fn encrypt_pipeline_cancellable<W: Write>(
    rx: Receiver<ArchiveMessage>,
    mut output_shares: Vec<W>,
    cipher_suite: CipherSuite,
    master_key: &[u8],
    bundle_id: [u8; 16],
    base_nonce_prefix: [u8; 16],
    cancel: &AtomicBool,
) -> Result<(), Box<dyn std::error::Error>> {
    if output_shares.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "At least one output share is required",
        )
        .into());
    }

    let cipher = StreamCipher::new(cipher_suite, master_key)?;
    let batch_limit = parallel_batch_limit();
    let mut pending: Vec<(u64, Zeroizing<Vec<u8>>)> = Vec::with_capacity(batch_limit);

    let mut chunk_index: u64 = 0;
    let mut total_plaintext_len: u64 = 0;

    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(cancelled_io_error().into());
        }

        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(ArchiveMessage::Chunk(plaintext)) => {
                if plaintext.is_empty() || plaintext.len() > CHUNK_SIZE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Invalid plaintext chunk size",
                    )
                    .into());
                }

                let current_index = chunk_index;

                total_plaintext_len = total_plaintext_len
                    .checked_add(plaintext.len() as u64)
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Plaintext stream length overflow",
                        )
                    })?;

                chunk_index = chunk_index.checked_add(1).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "Chunk counter overflow")
                })?;

                pending.push((current_index, plaintext));

                if pending.len() >= batch_limit {
                    flush_encrypted_batch(
                        &mut pending,
                        &cipher,
                        &bundle_id,
                        &base_nonce_prefix,
                        &mut output_shares,
                        cancel,
                    )?;
                }
            }

            Ok(ArchiveMessage::End) => {
                flush_encrypted_batch(
                    &mut pending,
                    &cipher,
                    &bundle_id,
                    &base_nonce_prefix,
                    &mut output_shares,
                    cancel,
                )?;

                if cancel.load(Ordering::Acquire) {
                    return Err(cancelled_io_error().into());
                }

                let final_ciphertext = cipher.encrypt_final_record(
                    &bundle_id,
                    &base_nonce_prefix,
                    chunk_index,
                    total_plaintext_len,
                )?;

                write_frame(&mut output_shares, &final_ciphertext, cancel)?;
                break;
            }

            Ok(ArchiveMessage::Cancelled) => {
                return Err(cancelled_io_error().into());
            }

            Ok(ArchiveMessage::Error(message)) => {
                return Err(io::Error::other(format!("Archive creation failed: {message}")).into());
            }

            Err(RecvTimeoutError::Timeout) => continue,

            Err(RecvTimeoutError::Disconnected) => {
                if cancel.load(Ordering::Acquire) {
                    return Err(cancelled_io_error().into());
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Archive producer stopped without an explicit End message",
                )
                .into());
            }
        }
    }

    for file in output_shares.iter_mut() {
        if cancel.load(Ordering::Acquire) {
            return Err(cancelled_io_error().into());
        }
        file.flush()?;
    }

    Ok(())
}

/// Encrypts the bounded archive stream across CPU cores in ordered batches
/// and broadcasts each encrypted frame sequentially to all output shares.
pub fn encrypt_pipeline<W: Write>(
    rx: Receiver<ArchiveMessage>,
    output_shares: Vec<W>,
    cipher_suite: CipherSuite,
    master_key: &[u8],
    bundle_id: [u8; 16],
    base_nonce_prefix: [u8; 16],
) -> Result<(), Box<dyn std::error::Error>> {
    let never_cancel = AtomicBool::new(false);
    encrypt_pipeline_cancellable(
        rx,
        output_shares,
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

    #[test]
    fn stream_cipher_round_trip_and_tamper_detection_all_suites() {
        let bundle_id = [0x11u8; 16];
        let nonce_prefix = [0x22u8; 16];
        let message = b"ombracrux v5 multi-cipher chunk payload";

        for suite in [
            CipherSuite::XChaCha20Poly1305,
            CipherSuite::Aes256GcmSiv,
            CipherSuite::CascadedXChaChaAes256GcmSiv,
        ] {
            let key: Vec<u8> = (0..suite.master_key_len()).map(|i| i as u8).collect();
            let cipher = StreamCipher::new(suite, &key).unwrap();

            let mut ct = cipher
                .encrypt_chunk(&bundle_id, &nonce_prefix, 0, message)
                .unwrap();
            assert_eq!(ct.len(), message.len() + suite.tag_overhead());

            let pt = cipher
                .decrypt_chunk(&bundle_id, &nonce_prefix, 0, &ct)
                .unwrap();
            assert_eq!(pt.as_slice(), message);

            assert!(cipher
                .decrypt_chunk(&bundle_id, &nonce_prefix, 1, &ct)
                .is_err());

            ct[0] ^= 0x01;
            assert!(cipher
                .decrypt_chunk(&bundle_id, &nonce_prefix, 0, &ct)
                .is_err());

            let final_ct = cipher
                .encrypt_final_record(&bundle_id, &nonce_prefix, 1, message.len() as u64)
                .unwrap();
            assert_eq!(final_ct.len(), suite.tag_overhead());

            cipher
                .verify_final_record(
                    &bundle_id,
                    &nonce_prefix,
                    1,
                    message.len() as u64,
                    &final_ct,
                )
                .unwrap();

            assert!(cipher
                .verify_final_record(
                    &bundle_id,
                    &nonce_prefix,
                    1,
                    (message.len() + 1) as u64,
                    &final_ct
                )
                .is_err());
        }
    }
}
