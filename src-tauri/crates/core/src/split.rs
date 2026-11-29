use anyhow::{anyhow, Result};
use rand::{rngs::OsRng, RngCore};
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

use crate::archive::stream_directory_to_memory;
use crate::crypto::{encrypt_pipeline, CHUNK_SIZE};
use crate::format::{CipherSuite, ShareHeader, FORMAT_VERSION, MAGIC_BYTES};
use crate::shares::split_key;

pub fn split_directory<W: Write>(
    src_dir: &Path,
    mut output_files: Vec<W>,
    threshold: u8,
    total_shares: u8,
    cipher_suite: CipherSuite,
) -> Result<()> {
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

    for (index, file) in output_files.iter_mut().enumerate() {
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
            ssss_share_data: key_shares[index].clone(),
            header_auth: [0u8; 32],
        };

        // Each share authenticates its own metadata, cipher suite, and Shamir fragment.
        header.sign(&master_key)?;
        header.write_to(&mut *file)?;
    }

    // Bounded-memory TAR streaming. No plaintext TAR file is created.
    let receiver = stream_directory_to_memory(src_dir, CHUNK_SIZE);

    encrypt_pipeline(
        receiver,
        output_files,
        cipher_suite,
        &master_key,
        bundle_id,
        base_nonce_prefix,
    )
    .map_err(|error| anyhow!("Encryption pipeline failed: {error}"))?;

    Ok(())
}
