use anyhow::{anyhow, Result};
use sharks::{Share, Sharks};
pub use zeroize::Zeroizing;

/// Allows `reconstruct_key` to borrow Shamir fragments directly from
/// `Zeroizing<Vec<u8>>`, slices, or vectors without cloning secret bytes.
pub trait AsShareBytes {
    fn as_share_bytes(&self) -> &[u8];
}

impl AsShareBytes for Zeroizing<Vec<u8>> {
    fn as_share_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsShareBytes for &Zeroizing<Vec<u8>> {
    fn as_share_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsShareBytes for Vec<u8> {
    fn as_share_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsShareBytes for &Vec<u8> {
    fn as_share_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsShareBytes for &[u8] {
    fn as_share_bytes(&self) -> &[u8] {
        self
    }
}

fn validate_key_len(key_len: usize) -> Result<()> {
    if key_len != 32 && key_len != 64 {
        return Err(anyhow!(
            "Unsupported master key length: expected 32 (256-bit) or 64 (512-bit), got {}",
            key_len
        ));
    }
    Ok(())
}

/// Splits a 256-bit (32-byte) or 512-bit (64-byte) master key into `total_shares`
/// using Shamir's Secret Sharing over GF(2^8), requiring at least `threshold`
/// shares to reconstruct.
///
/// Returned fragment buffers are wrapped in `Zeroizing<Vec<u8>>`. Note that
/// intermediate allocations made internally by the `sharks` crate remain
/// outside Ombracrux's direct control.
pub fn split_key(key: &[u8], threshold: u8, total_shares: u8) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    validate_key_len(key.len())?;

    if threshold == 0 || total_shares == 0 || threshold > total_shares {
        return Err(anyhow!(
            "Invalid split parameters: threshold must be >= 1 and <= total_shares"
        ));
    }

    let sharks = Sharks(threshold);
    let dealer = sharks.dealer(key);

    let shares: Vec<Zeroizing<Vec<u8>>> = dealer
        .take(total_shares as usize)
        .map(|s| Zeroizing::new(Vec::from(&s)))
        .collect();

    Ok(shares)
}

/// Reconstructs the master key of `expected_key_len` bytes from a slice of
/// Shamir share buffers. Both the intermediate secret buffer and returned key
/// are wrapped in `Zeroizing` so Ombracrux-owned key material is wiped on drop.
pub fn reconstruct_key<S: AsShareBytes>(
    shares_bytes: &[S],
    threshold: u8,
    expected_key_len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    validate_key_len(expected_key_len)?;

    if threshold == 0 {
        return Err(anyhow!("Threshold must be at least 1"));
    }

    if shares_bytes.len() < threshold as usize {
        return Err(anyhow!(
            "Insufficient shares: got {}, need at least {}",
            shares_bytes.len(),
            threshold
        ));
    }

    let mut shares = Vec::with_capacity(shares_bytes.len());
    for b in shares_bytes {
        let share = Share::try_from(b.as_share_bytes())
            .map_err(|e| anyhow!("Corrupted share data: {}", e))?;
        shares.push(share);
    }

    let sharks = Sharks(threshold);
    let secret = Zeroizing::new(
        sharks
            .recover(shares.as_slice())
            .map_err(|e| anyhow!("Failed to reconstruct secret: {}", e))?,
    );

    if secret.len() != expected_key_len {
        return Err(anyhow!(
            "Reconstructed key has invalid length: expected {}, got {}",
            expected_key_len,
            secret.len()
        ));
    }

    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_split_and_reconstruct_exact_threshold() {
        let master_key = [42u8; 32];
        let shares = split_key(&master_key, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);
        assert_eq!(shares[0].len(), 33);

        let subset = &shares[1..4];
        let recovered = reconstruct_key(subset, 3, 32).unwrap();
        assert_eq!(recovered.as_slice(), &master_key);
    }

    #[test]
    fn test_split_and_reconstruct_512_bit_cascaded_key() {
        let mut master_key = [0u8; 64];
        for (i, byte) in master_key.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(7).wrapping_add(13);
        }

        let shares = split_key(&master_key, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);
        assert_eq!(shares[0].len(), 65);

        let subset = [&shares[0], &shares[2], &shares[4]];
        let recovered = reconstruct_key(&subset, 3, 64).unwrap();
        assert_eq!(recovered.as_slice(), &master_key);
    }

    #[test]
    fn test_reconstruct_fails_with_insufficient_shares() {
        let master_key = [99u8; 32];
        let shares = split_key(&master_key, 3, 5).unwrap();

        let subset = &shares[0..2];
        assert!(reconstruct_key(subset, 3, 32).is_err());
    }

    #[test]
    fn test_invalid_split_parameters() {
        let master_key = [1u8; 32];
        assert!(split_key(&master_key, 0, 5).is_err());
        assert!(split_key(&master_key, 5, 0).is_err());
        assert!(split_key(&master_key, 6, 5).is_err());
    }

    #[test]
    fn test_invalid_key_length_rejected() {
        let short_key = [7u8; 16];
        assert!(split_key(&short_key, 2, 3).is_err());

        let valid_shares = split_key(&[5u8; 32], 2, 3).unwrap();
        assert!(reconstruct_key(&valid_shares[0..2], 2, 64).is_err());
        assert!(reconstruct_key(&valid_shares[0..2], 2, 16).is_err());
    }
}
