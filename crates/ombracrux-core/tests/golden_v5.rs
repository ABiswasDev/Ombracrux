use ombracrux_core::format::{CipherSuite, ShareHeader, FORMAT_VERSION, MAGIC_BYTES};
use ombracrux_core::hygiene::HYGIENE_LOCK_FILE_NAME;
use ombracrux_core::restore::restore_pipeline;
use ombracrux_core::shares::{reconstruct_key, Zeroizing};
use ombracrux_core::split::split_directory;
use ombracrux_core::verify::verify_payload_stream;

use std::fs::{self, File};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use tempfile::tempdir;

const ALPHA_BYTES: &[u8] = b"Ombracrux v5 frozen golden fixture payload\n";

const GOLDEN_SUITES: [(&str, CipherSuite); 3] = [
    ("xchacha20", CipherSuite::XChaCha20Poly1305),
    ("aes256gcmsiv", CipherSuite::Aes256GcmSiv),
    ("cascaded", CipherSuite::CascadedXChaChaAes256GcmSiv),
];

fn beta_bytes() -> Vec<u8> {
    (0u8..=255u8).collect()
}

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("v5")
}

fn non_lock_entry_count(dir: &Path) -> usize {
    fs::read_dir(dir)
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .ok()
                .and_then(|e| e.file_name().to_str().map(str::to_owned))
                .as_deref()
                != Some(HYGIENE_LOCK_FILE_NAME)
        })
        .count()
}

fn load_fixture_shares(dir_name: &str) -> Vec<Vec<u8>> {
    let dir = fixtures_root().join(dir_name);
    (1..=3)
        .map(|idx| {
            let path = dir.join(format!("golden.part{idx}.ombracrx"));
            fs::read(&path).unwrap_or_else(|err| {
                panic!(
                    "Missing golden fixture {} ({err}). Generate fixtures once with:\n\
                     cargo test -p ombracrux-core --test golden_v5 generate_v5_golden_fixtures -- --ignored",
                    path.display()
                )
            })
        })
        .collect()
}

/// One-time generator for the frozen v5 binary test vectors.
/// Refuses to overwrite existing fixtures unless OVERWRITE_GOLDEN=1 is set.
#[test]
#[ignore = "Run explicitly to generate frozen v5 golden fixtures"]
fn generate_v5_golden_fixtures() {
    let overwrite = std::env::var("OVERWRITE_GOLDEN").as_deref() == Ok("1");
    let root = fixtures_root();

    let temp = tempdir().unwrap();
    let src = temp.path().join("golden_src");
    fs::create_dir_all(src.join("nested")).unwrap();
    fs::write(src.join("alpha.txt"), ALPHA_BYTES).unwrap();
    fs::write(src.join("nested").join("beta.bin"), beta_bytes()).unwrap();
    fs::write(src.join("empty.dat"), b"").unwrap();

    for (dir_name, suite) in GOLDEN_SUITES {
        let suite_dir = root.join(dir_name);
        fs::create_dir_all(&suite_dir).unwrap();

        let paths: Vec<PathBuf> = (1..=3)
            .map(|idx| suite_dir.join(format!("golden.part{idx}.ombracrx")))
            .collect();

        if !overwrite && paths.iter().any(|p| p.exists()) {
            panic!(
                "Golden fixtures already exist in {}. Set OVERWRITE_GOLDEN=1 to regenerate.",
                suite_dir.display()
            );
        }

        let files: Vec<File> = paths
            .iter()
            .map(|p| File::create(p).expect("create golden fixture file"))
            .collect();

        split_directory(&src, files, 2, 3, suite).expect("split golden fixture vault");
    }
}

#[test]
fn golden_v5_all_suites_verify_and_restore_bit_for_bit() {
    let expected_beta = beta_bytes();
    let expected_plaintext_bytes = (ALPHA_BYTES.len() + expected_beta.len()) as u64;

    for (dir_name, expected_suite) in GOLDEN_SUITES {
        let raw_shares = load_fixture_shares(dir_name);
        assert_eq!(raw_shares.len(), 3);

        let mut headers = Vec::with_capacity(3);
        let mut header_offsets = Vec::with_capacity(3);

        for (idx, bytes) in raw_shares.iter().enumerate() {
            let mut cursor = Cursor::new(bytes.as_slice());
            let header = ShareHeader::read_from(&mut cursor).unwrap();

            assert_eq!(header.magic, *MAGIC_BYTES);
            assert_eq!(header.version, FORMAT_VERSION);
            assert_eq!(header.cipher_suite, expected_suite);
            assert_eq!(header.threshold, 2);
            assert_eq!(header.total_shares, 3);
            assert_eq!(header.share_index, (idx + 1) as u8);
            assert_eq!(
                cursor.position() as usize,
                expected_suite.serialized_header_len()
            );

            header_offsets.push(cursor.position() as usize);
            headers.push(header);
        }

        // Confirm every share belongs to the exact same bundle and nonce prefix.
        for header in &headers[1..] {
            assert_eq!(header.bundle_id, headers[0].bundle_id);
            assert_eq!(header.base_nonce_prefix, headers[0].base_nonce_prefix);
        }

        // Every 2-of-3 subset must reconstruct the exact same master key and authenticate all 3 headers.
        let mut first_key: Option<Zeroizing<Vec<u8>>> = None;
        for (a, b) in [(0usize, 1usize), (0, 2), (1, 2)] {
            let key = reconstruct_key(
                &[&headers[a].ssss_share_data, &headers[b].ssss_share_data],
                2,
                expected_suite.master_key_len(),
            )
            .unwrap();

            for header in &headers {
                header.verify_auth(&key).unwrap();
            }

            if let Some(ref prev) = first_key {
                assert_eq!(prev.as_slice(), key.as_slice());
            } else {
                first_key = Some(key);
            }
        }

        let master_key = first_key.unwrap();

        // Dry-run verify all 3 frozen shares in memory.
        for (idx, bytes) in raw_shares.iter().enumerate() {
            let payload = &bytes[header_offsets[idx]..];
            let report = verify_payload_stream(
                Cursor::new(payload),
                expected_suite,
                &master_key,
                headers[idx].bundle_id,
                headers[idx].base_nonce_prefix,
            )
            .unwrap();

            assert_eq!(report.files_verified, 3);
            assert_eq!(report.dirs_verified, 1);
            assert_eq!(report.plaintext_bytes_verified, expected_plaintext_bytes);
            assert_eq!(report.chunks_verified, 1);
        }

        // Full restore from Share #2 must reproduce every file bit-for-bit.
        let temp = tempdir().unwrap();
        let output_root = temp.path().join("restored");
        fs::create_dir(&output_root).unwrap();

        let payload = &raw_shares[1][header_offsets[1]..];
        let restored = restore_pipeline(
            Cursor::new(payload),
            expected_suite,
            &master_key,
            headers[1].bundle_id,
            headers[1].base_nonce_prefix,
            &output_root,
        )
        .unwrap();

        assert_eq!(fs::read(restored.join("alpha.txt")).unwrap(), ALPHA_BYTES);
        assert_eq!(
            fs::read(restored.join("nested").join("beta.bin")).unwrap(),
            expected_beta
        );
        assert_eq!(fs::read(restored.join("empty.dat")).unwrap(), b"");
    }
}

#[test]
fn golden_v5_tamper_truncation_and_trailing_bytes_are_rejected() {
    for (dir_name, expected_suite) in GOLDEN_SUITES {
        let raw_shares = load_fixture_shares(dir_name);

        let mut c0 = Cursor::new(raw_shares[0].as_slice());
        let mut c1 = Cursor::new(raw_shares[1].as_slice());
        let h0 = ShareHeader::read_from(&mut c0).unwrap();
        let h1 = ShareHeader::read_from(&mut c1).unwrap();
        let offset = c0.position() as usize;

        let master_key = reconstruct_key(
            &[&h0.ssss_share_data, &h1.ssss_share_data],
            2,
            expected_suite.master_key_len(),
        )
        .unwrap();

        // 1. Tampered cipher_suite byte in header must fail parsing or HMAC authentication.
        let mut swapped_cipher = raw_shares[0].clone();
        swapped_cipher[10] = match expected_suite {
            CipherSuite::XChaCha20Poly1305 => CipherSuite::Aes256GcmSiv.id(),
            CipherSuite::Aes256GcmSiv => CipherSuite::XChaCha20Poly1305.id(),
            CipherSuite::CascadedXChaChaAes256GcmSiv => CipherSuite::XChaCha20Poly1305.id(),
        };
        let header_check = ShareHeader::read_from(Cursor::new(&swapped_cipher))
            .and_then(|hdr| hdr.verify_auth(&master_key));
        assert!(header_check.is_err());

        // 2. Single bit flip inside encrypted payload must fail verify and restore without publishing output.
        let mut flipped_payload = raw_shares[0][offset..].to_vec();
        flipped_payload[8] ^= 0x01;
        assert!(verify_payload_stream(
            Cursor::new(&flipped_payload),
            expected_suite,
            &master_key,
            h0.bundle_id,
            h0.base_nonce_prefix,
        )
        .is_err());

        let temp_flip = tempdir().unwrap();
        assert!(restore_pipeline(
            Cursor::new(&flipped_payload),
            expected_suite,
            &master_key,
            h0.bundle_id,
            h0.base_nonce_prefix,
            temp_flip.path(),
        )
        .is_err());
        assert_eq!(non_lock_entry_count(temp_flip.path()), 0);

        // 3. Truncated final authenticated EOF frame must fail.
        let mut truncated = raw_shares[0][offset..].to_vec();
        let final_frame_len = 4 + expected_suite.tag_overhead();
        truncated.truncate(truncated.len() - final_frame_len);
        assert!(verify_payload_stream(
            Cursor::new(&truncated),
            expected_suite,
            &master_key,
            h0.bundle_id,
            h0.base_nonce_prefix,
        )
        .is_err());

        // 4. Extra unauthenticated trailing byte after EOF frame must fail.
        let mut trailing = raw_shares[0][offset..].to_vec();
        trailing.push(0xFF);
        assert!(verify_payload_stream(
            Cursor::new(&trailing),
            expected_suite,
            &master_key,
            h0.bundle_id,
            h0.base_nonce_prefix,
        )
        .is_err());
    }
}

#[test]
fn golden_rejects_legacy_v4_header() {
    let mut legacy_v4 = Vec::new();
    legacy_v4.extend_from_slice(MAGIC_BYTES);
    legacy_v4.extend_from_slice(&4u16.to_be_bytes());
    legacy_v4.extend_from_slice(&[0u8; 102]);

    let err = ShareHeader::read_from(Cursor::new(legacy_v4)).unwrap_err();
    assert!(err.to_string().contains("Unsupported share format version"));
}
