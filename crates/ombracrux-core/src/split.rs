use anyhow::{anyhow, Result};
use rand::{rngs::OsRng, RngCore};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use zeroize::Zeroizing;

use crate::archive::stream_directory_to_memory_cancellable;
use crate::crypto::{encrypt_pipeline_cancellable, CHUNK_SIZE};
use crate::format::{CipherSuite, ShareHeader, FORMAT_VERSION, MAGIC_BYTES};
use crate::shares::split_key;

pub fn split_directory_cancellable<W: Write>(
    src_dir: &Path,
    mut output_files: Vec<W>,
    threshold: u8,
    total_shares: u8,
    cipher_suite: CipherSuite,
    cancel: Arc<AtomicBool>,
) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(anyhow!("Operation cancelled by user"));
    }

    if !src_dir.is_dir() {
        return Err(anyhow!("The selected source path is not a directory"));
    }

    if total_shares == 0 || threshold == 0 || threshold > total_shares {
        return Err(anyhow!(
            "Invalid threshold parameters: require 1 <= threshold <= total shares"
        ));
    }

    if output_files.len() != total_shares as usize {
        return Err(anyhow!("Number of output files must match total_shares"));
    }

    let mut master_key = Zeroizing::new(vec![0u8; cipher_suite.master_key_len()]);
    OsRng.fill_bytes(&mut master_key);

    let mut bundle_id = [0u8; 16];
    OsRng.fill_bytes(&mut bundle_id);

    let mut base_nonce_prefix = [0u8; 16];
    OsRng.fill_bytes(&mut base_nonce_prefix);

    let key_shares = split_key(&master_key, threshold, total_shares)?;

    for (index, (file, share_fragment)) in output_files.iter_mut().zip(key_shares).enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err(anyhow!("Operation cancelled by user"));
        }

        let share_index = u8::try_from(index + 1)
            .map_err(|_| anyhow!("Share index exceeds the supported range"))?;

        let mut header = ShareHeader {
            magic: *MAGIC_BYTES,
            version: FORMAT_VERSION,
            cipher_suite,
            bundle_id,
            total_shares,
            threshold,
            share_index,
            base_nonce_prefix,
            ssss_share_data: share_fragment,
            header_auth: [0u8; 32],
        };

        // Each share authenticates its own metadata, cipher suite, and Shamir fragment.
        // Moving `share_fragment` avoids cloning and wipes it as soon as `header` drops.
        header.sign(&master_key)?;
        header.write_to(&mut *file)?;
    }

    // Bounded-memory TAR streaming. No plaintext TAR file is created.
    let receiver = stream_directory_to_memory_cancellable(src_dir, CHUNK_SIZE, Arc::clone(&cancel));

    encrypt_pipeline_cancellable(
        receiver,
        output_files,
        cipher_suite,
        &master_key,
        bundle_id,
        base_nonce_prefix,
        &cancel,
    )
    .map_err(|error| {
        if cancel.load(Ordering::Relaxed) {
            anyhow!("Operation cancelled by user")
        } else {
            anyhow!("Encryption pipeline failed: {error}")
        }
    })?;

    Ok(())
}

pub fn split_directory<W: Write>(
    src_dir: &Path,
    output_files: Vec<W>,
    threshold: u8,
    total_shares: u8,
    cipher_suite: CipherSuite,
) -> Result<()> {
    split_directory_cancellable(
        src_dir,
        output_files,
        threshold,
        total_shares,
        cipher_suite,
        Arc::new(AtomicBool::new(false)),
    )
}
