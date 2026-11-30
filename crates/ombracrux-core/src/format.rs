use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

pub const MAGIC_BYTES: &[u8; 8] = b"OMBRACRX";
pub const FORMAT_VERSION: u16 = 5;

const MAX_SSSS_SHARE_LEN: usize = 4096;
const HEADER_AUTH_INFO: &[u8] = b"ombracrux/v5/share-header-auth";
const HEADER_AUTH_DOMAIN: &[u8] = b"Ombracrux authenticated share header v5\0";

type HeaderMac = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum CipherSuite {
    #[default]
    XChaCha20Poly1305 = 1,
    Aes256GcmSiv = 2,
    CascadedXChaChaAes256GcmSiv = 3,
}

impl CipherSuite {
    pub const fn id(self) -> u8 {
        self as u8
    }

    pub fn from_id(id: u8) -> io::Result<Self> {
        match id {
            1 => Ok(Self::XChaCha20Poly1305),
            2 => Ok(Self::Aes256GcmSiv),
            3 => Ok(Self::CascadedXChaChaAes256GcmSiv),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unsupported cipher suite ID: {id}"),
            )),
        }
    }

    pub const fn code(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305 => "xchacha20-poly1305",
            Self::Aes256GcmSiv => "aes-256-gcm-siv",
            Self::CascadedXChaChaAes256GcmSiv => "cascaded-xchacha20-aes256-gcm-siv",
        }
    }

    pub fn from_code(code: &str) -> io::Result<Self> {
        match code.trim().to_ascii_lowercase().as_str() {
            "xchacha20-poly1305" | "xchacha20poly1305" | "xchacha" => Ok(Self::XChaCha20Poly1305),
            "aes-256-gcm-siv" | "aes256gcmsiv" | "aes-gcm-siv" => Ok(Self::Aes256GcmSiv),
            "cascaded-xchacha20-aes256-gcm-siv"
            | "xchacha20-aes256-gcm-siv"
            | "cascaded"
            | "cascade" => Ok(Self::CascadedXChaChaAes256GcmSiv),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Unsupported cipher suite: '{code}'"),
            )),
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305 => "XChaCha20-Poly1305 (256-bit)",
            Self::Aes256GcmSiv => "AES-256-GCM-SIV (256-bit)",
            Self::CascadedXChaChaAes256GcmSiv => {
                "XChaCha20-Poly1305 (AES-256-GCM-SIV) [512-bit Cascaded]"
            }
        }
    }

    /// Length in bytes of the raw master secret split via Shamir's Secret Sharing.
    pub const fn master_key_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 32,
            Self::Aes256GcmSiv => 32,
            Self::CascadedXChaChaAes256GcmSiv => 64,
        }
    }

    /// Expected serialized byte length of a single `sharks` share (1-byte x + key bytes).
    pub const fn expected_ssss_share_len(self) -> usize {
        self.master_key_len() + 1
    }

    /// Authentication tag overhead per encrypted frame (excluding the 4-byte length prefix).
    pub const fn tag_overhead(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 16,
            Self::Aes256GcmSiv => 16,
            Self::CascadedXChaChaAes256GcmSiv => 32,
        }
    }

    /// Exact serialized byte length of a v5 `ShareHeader` for this cipher suite.
    pub const fn serialized_header_len(self) -> usize {
        // magic(8) + version(2) + cipher_suite(1) + bundle_id(16)
        // + total_shares(1) + threshold(1) + share_index(1)
        // + base_nonce_prefix(16) + share_len(2) + header_auth(32) = 80 bytes
        80 + self.expected_ssss_share_len()
    }
}

pub struct ShareHeader {
    pub magic: [u8; 8],
    pub version: u16,
    pub cipher_suite: CipherSuite,
    pub bundle_id: [u8; 16],
    pub total_shares: u8,
    pub threshold: u8,
    pub share_index: u8,
    pub base_nonce_prefix: [u8; 16],
    pub ssss_share_data: Zeroizing<Vec<u8>>,
    pub header_auth: [u8; 32],
}

impl fmt::Debug for ShareHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareHeader")
            .field("magic", &self.magic)
            .field("version", &self.version)
            .field("cipher_suite", &self.cipher_suite)
            .field("bundle_id", &self.bundle_id)
            .field("total_shares", &self.total_shares)
            .field("threshold", &self.threshold)
            .field("share_index", &self.share_index)
            .field("base_nonce_prefix", &self.base_nonce_prefix)
            .field(
                "ssss_share_data",
                &format_args!("<REDACTED ({} bytes)>", self.ssss_share_data.len()),
            )
            .field("header_auth", &self.header_auth)
            .finish()
    }
}

impl ShareHeader {
    fn validate(&self) -> io::Result<()> {
        if self.magic != *MAGIC_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid share magic bytes",
            ));
        }

        if self.version != FORMAT_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unsupported share format version",
            ));
        }

        if self.total_shares == 0 || self.threshold == 0 || self.threshold > self.total_shares {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid threshold or total-share count",
            ));
        }

        if self.share_index == 0 || self.share_index > self.total_shares {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Share index is outside the valid range",
            ));
        }

        let expected_len = self.cipher_suite.expected_ssss_share_len();
        if self.ssss_share_data.len() != expected_len
            || self.ssss_share_data.len() > MAX_SSSS_SHARE_LEN
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Invalid Shamir share-data length: expected {}, got {}",
                    expected_len,
                    self.ssss_share_data.len()
                ),
            ));
        }

        Ok(())
    }

    fn create_mac(&self, master_key: &[u8]) -> io::Result<HeaderMac> {
        self.validate()?;

        if master_key.len() != self.cipher_suite.master_key_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Master key length mismatch for {}: expected {} bytes, got {}",
                    self.cipher_suite.display_name(),
                    self.cipher_suite.master_key_len(),
                    master_key.len()
                ),
            ));
        }

        let hkdf = Hkdf::<Sha256>::new(Some(&self.bundle_id[..]), master_key);

        let mut derived_key = Zeroizing::new([0u8; 32]);

        hkdf.expand(HEADER_AUTH_INFO, &mut derived_key[..])
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Could not derive the header-authentication key",
                )
            })?;

        let mut mac = HeaderMac::new_from_slice(&derived_key[..]).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Could not initialize header authentication",
            )
        })?;

        // Domain separation prevents ambiguity with other uses of HMAC.
        mac.update(HEADER_AUTH_DOMAIN);

        // Authenticate every security-relevant header field, including
        // the cipher suite identifier and serialized Shamir share data.
        mac.update(&self.magic);
        mac.update(&self.version.to_be_bytes());
        mac.update(&[self.cipher_suite.id()]);
        mac.update(&self.bundle_id);
        mac.update(&[self.total_shares, self.threshold, self.share_index]);
        mac.update(&self.base_nonce_prefix);

        let share_len = u16::try_from(self.ssss_share_data.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Shamir share-data length exceeds the format limit",
            )
        })?;

        mac.update(&share_len.to_be_bytes());
        mac.update(&self.ssss_share_data);

        Ok(mac)
    }

    /// Calculates and stores the authenticator for this individual share.
    pub fn sign(&mut self, master_key: &[u8]) -> io::Result<()> {
        let tag = self.create_mac(master_key)?.finalize().into_bytes();
        self.header_auth.copy_from_slice(&tag);
        Ok(())
    }

    /// Verifies the header tag in constant time using HMAC verification.
    pub fn verify_auth(&self, master_key: &[u8]) -> io::Result<()> {
        self.create_mac(master_key)?
            .verify_slice(&self.header_auth)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Share header authentication failed",
                )
            })
    }

    pub fn write_to<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.validate()?;

        writer.write_all(&self.magic)?;
        writer.write_u16::<BigEndian>(self.version)?;
        writer.write_u8(self.cipher_suite.id())?;
        writer.write_all(&self.bundle_id)?;
        writer.write_u8(self.total_shares)?;
        writer.write_u8(self.threshold)?;
        writer.write_u8(self.share_index)?;
        writer.write_all(&self.base_nonce_prefix)?;

        let share_len = u16::try_from(self.ssss_share_data.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Shamir share-data length exceeds the format limit",
            )
        })?;

        writer.write_u16::<BigEndian>(share_len)?;
        writer.write_all(&self.ssss_share_data)?;
        writer.write_all(&self.header_auth)?;

        Ok(())
    }

    pub fn read_from<R: Read>(mut reader: R) -> io::Result<Self> {
        let mut magic = [0u8; 8];
        reader.read_exact(&mut magic)?;
        if magic != *MAGIC_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid share magic bytes",
            ));
        }

        let version = reader.read_u16::<BigEndian>()?;
        if version != FORMAT_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Unsupported share format version: v{version} (expected v{FORMAT_VERSION})"
                ),
            ));
        }

        let cipher_suite = CipherSuite::from_id(reader.read_u8()?)?;

        let mut bundle_id = [0u8; 16];
        reader.read_exact(&mut bundle_id)?;

        let total_shares = reader.read_u8()?;
        let threshold = reader.read_u8()?;
        let share_index = reader.read_u8()?;

        let mut base_nonce_prefix = [0u8; 16];
        reader.read_exact(&mut base_nonce_prefix)?;

        let share_len = reader.read_u16::<BigEndian>()? as usize;

        if share_len == 0 || share_len > MAX_SSSS_SHARE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid Shamir share-data length",
            ));
        }

        let mut ssss_share_data = Zeroizing::new(vec![0u8; share_len]);
        reader.read_exact(&mut ssss_share_data)?;

        let mut header_auth = [0u8; 32];
        reader.read_exact(&mut header_auth)?;

        let header = Self {
            magic,
            version,
            cipher_suite,
            bundle_id,
            total_shares,
            threshold,
            share_index,
            base_nonce_prefix,
            ssss_share_data,
            header_auth,
        };

        header.validate()?;
        Ok(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_header(suite: CipherSuite) -> ShareHeader {
        ShareHeader {
            magic: *MAGIC_BYTES,
            version: FORMAT_VERSION,
            cipher_suite: suite,
            bundle_id: [3u8; 16],
            total_shares: 5,
            threshold: 3,
            share_index: 1,
            base_nonce_prefix: [7u8; 16],
            ssss_share_data: Zeroizing::new(vec![1u8; suite.expected_ssss_share_len()]),
            header_auth: [0u8; 32],
        }
    }

    #[test]
    fn share_header_debug_redacts_shamir_fragment() {
        let mut header = sample_header(CipherSuite::XChaCha20Poly1305);
        header.ssss_share_data = Zeroizing::new(vec![0xAB; 33]);

        let rendered = format!("{header:?}");
        assert!(rendered.contains("<REDACTED (33 bytes)>"));
        assert!(!rendered.contains("171, 171, 171"));
    }

    #[test]
    fn header_authentication_survives_serialization_for_all_suites() {
        for suite in [
            CipherSuite::XChaCha20Poly1305,
            CipherSuite::Aes256GcmSiv,
            CipherSuite::CascadedXChaChaAes256GcmSiv,
        ] {
            let key = vec![42u8; suite.master_key_len()];
            let mut header = sample_header(suite);

            header.sign(&key).unwrap();
            header.verify_auth(&key).unwrap();

            let mut serialized = Vec::new();
            header.write_to(&mut serialized).unwrap();
            assert_eq!(serialized.len(), suite.serialized_header_len());

            let decoded = ShareHeader::read_from(Cursor::new(serialized)).unwrap();
            assert_eq!(decoded.cipher_suite, suite);
            decoded.verify_auth(&key).unwrap();
        }
    }

    #[test]
    fn modified_share_data_fails_authentication() {
        let key = [42u8; 32];
        let mut header = sample_header(CipherSuite::XChaCha20Poly1305);

        header.sign(&key).unwrap();
        header.ssss_share_data[0] ^= 0x80;

        assert!(header.verify_auth(&key).is_err());
    }

    #[test]
    fn modified_share_index_fails_authentication() {
        let key = [42u8; 32];
        let mut header = sample_header(CipherSuite::XChaCha20Poly1305);

        header.sign(&key).unwrap();
        header.share_index = 2;

        assert!(header.verify_auth(&key).is_err());
    }

    #[test]
    fn modified_cipher_suite_fails_authentication() {
        let key = [42u8; 32];
        let mut header = sample_header(CipherSuite::XChaCha20Poly1305);

        header.sign(&key).unwrap();
        header.cipher_suite = CipherSuite::Aes256GcmSiv;

        assert!(header.verify_auth(&key).is_err());
    }

    #[test]
    fn incorrect_master_key_fails_authentication() {
        let mut header = sample_header(CipherSuite::XChaCha20Poly1305);
        header.sign(&[42u8; 32]).unwrap();

        assert!(header.verify_auth(&[43u8; 32]).is_err());
    }

    #[test]
    fn modified_serialized_header_tag_fails_authentication() {
        let key = [42u8; 32];
        let mut header = sample_header(CipherSuite::Aes256GcmSiv);

        header.sign(&key).unwrap();

        let mut serialized = Vec::new();
        header.write_to(&mut serialized).unwrap();

        // The authentication tag occupies the final 32 bytes.
        let last_byte = serialized.len() - 1;
        serialized[last_byte] ^= 0x01;

        let decoded = ShareHeader::read_from(Cursor::new(serialized)).unwrap();

        assert!(decoded.verify_auth(&key).is_err());
    }

    #[test]
    fn legacy_v4_header_is_rejected_with_unsupported_version() {
        let mut legacy = Vec::new();
        legacy.extend_from_slice(MAGIC_BYTES);
        legacy.extend_from_slice(&4u16.to_be_bytes());
        legacy.extend_from_slice(&[0u8; 102]);

        let err = ShareHeader::read_from(Cursor::new(legacy)).unwrap_err();
        assert!(err.to_string().contains("Unsupported share format version"));
    }
}
