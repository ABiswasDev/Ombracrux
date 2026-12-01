use byteorder::{BigEndian, WriteBytesExt};
use ombracrux_core::crypto::StreamCipher;
use ombracrux_core::format::{CipherSuite, ShareHeader, FORMAT_VERSION, MAGIC_BYTES};
use ombracrux_core::hygiene::HYGIENE_LOCK_FILE_NAME;
use ombracrux_core::restore::restore_pipeline;
use ombracrux_core::shares::{reconstruct_key, Zeroizing};
use ombracrux_core::split::split_directory;
use ombracrux_core::tar_policy::TarPolicyValidator;
use ombracrux_core::verify::verify_payload_stream;

use std::fs::{self, File};
use std::io::{self, Cursor};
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

fn fuzz_corpus_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates directory")
        .parent()
        .expect("workspace root")
        .join("fuzz")
        .join("corpus")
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

fn fix_tar_header_checksum(block: &mut [u8]) {
    block[148..156].fill(b' ');
    let sum: u32 = block[..512].iter().map(|&b| u32::from(b)).sum();
    let field = format!("{sum:06o}\0 ");
    block[148..156].copy_from_slice(field.as_bytes());
}

fn validate_tar_archive(bytes: &[u8]) -> io::Result<()> {
    let mut archive = tar::Archive::new(Cursor::new(bytes));
    let mut validator = TarPolicyValidator::new();
    for entry_res in archive.entries()? {
        let entry = entry_res?;
        validator.validate_entry(&entry)?;
    }
    Ok(())
}

fn build_valid_basic_tar() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());

    let mut dir_hdr = tar::Header::new_gnu();
    dir_hdr.set_entry_type(tar::EntryType::Directory);
    dir_hdr.set_size(0);
    dir_hdr.set_mode(0o755);
    dir_hdr.set_cksum();
    builder
        .append_data(&mut dir_hdr, "nested", &[][..])
        .unwrap();

    let mut alpha_hdr = tar::Header::new_gnu();
    alpha_hdr.set_entry_type(tar::EntryType::Regular);
    alpha_hdr.set_size(ALPHA_BYTES.len() as u64);
    alpha_hdr.set_mode(0o644);
    alpha_hdr.set_cksum();
    builder
        .append_data(&mut alpha_hdr, "alpha.txt", ALPHA_BYTES)
        .unwrap();

    let beta = beta_bytes();
    let mut beta_hdr = tar::Header::new_gnu();
    beta_hdr.set_entry_type(tar::EntryType::Regular);
    beta_hdr.set_size(beta.len() as u64);
    beta_hdr.set_mode(0o644);
    beta_hdr.set_cksum();
    builder
        .append_data(&mut beta_hdr, "nested/beta.bin", beta.as_slice())
        .unwrap();

    let mut empty_hdr = tar::Header::new_gnu();
    empty_hdr.set_entry_type(tar::EntryType::Regular);
    empty_hdr.set_size(0);
    empty_hdr.set_mode(0o644);
    empty_hdr.set_cksum();
    builder
        .append_data(&mut empty_hdr, "empty.dat", &[][..])
        .unwrap();

    builder.finish().unwrap();
    builder.into_inner().unwrap()
}

fn build_valid_longlink_and_pax_tar() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());

    let long_path = "a_very_long_directory_segment_for_fuzzing_gnu_longlink_tar_headers_part_one/\
                     a_very_long_directory_segment_for_fuzzing_gnu_longlink_tar_headers_part_two/\
                     deep_file.txt";
    let payload = b"longlink + pax fuzz payload\n";

    let mut long_hdr = tar::Header::new_gnu();
    long_hdr.set_entry_type(tar::EntryType::Regular);
    long_hdr.set_size(payload.len() as u64);
    long_hdr.set_mode(0o644);
    long_hdr.set_cksum();
    builder
        .append_data(&mut long_hdr, long_path, &payload[..])
        .unwrap();

    builder
        .append_pax_extensions([("comment", b"ombracrux-pax-seed".as_slice())])
        .unwrap();

    let mut pax_hdr = tar::Header::new_ustar();
    pax_hdr.set_entry_type(tar::EntryType::Regular);
    pax_hdr.set_size(payload.len() as u64);
    pax_hdr.set_mode(0o644);
    pax_hdr.set_cksum();
    builder
        .append_data(&mut pax_hdr, "pax_entry.txt", &payload[..])
        .unwrap();

    builder.finish().unwrap();
    builder.into_inner().unwrap()
}

fn build_adversarial_traversal_tar() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let payload = b"escape";
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Regular);
    hdr.set_size(payload.len() as u64);
    hdr.set_mode(0o644);
    hdr.set_cksum();
    builder
        .append_data(&mut hdr, "aa/escape.txt", &payload[..])
        .unwrap();
    builder.finish().unwrap();

    let mut bytes = builder.into_inner().unwrap();
    assert_eq!(&bytes[0..3], b"aa/");
    bytes[0..3].copy_from_slice(b"../");
    fix_tar_header_checksum(&mut bytes[0..512]);
    bytes
}

fn build_adversarial_duplicate_tar() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for body in [b"first".as_slice(), b"second".as_slice()] {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_size(body.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        builder.append_data(&mut hdr, "dup.txt", body).unwrap();
    }
    builder.finish().unwrap();
    builder.into_inner().unwrap()
}

fn build_adversarial_symlink_tar() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Symlink);
    hdr.set_size(0);
    hdr.set_mode(0o777);
    hdr.set_cksum();
    builder
        .append_link(&mut hdr, "bad_link", "target.txt")
        .unwrap();
    builder.finish().unwrap();
    builder.into_inner().unwrap()
}

fn encrypt_fuzz_stream(
    suite: CipherSuite,
    key: &[u8],
    bundle_id: [u8; 16],
    nonce_prefix: [u8; 16],
    plaintext: &[u8],
    split_chunk_size: usize,
) -> Vec<u8> {
    let cipher = StreamCipher::new(suite, key).expect("init fuzz StreamCipher");
    let mut out = Vec::new();
    let mut chunk_index = 0u64;
    let mut total_len = 0u64;

    for chunk in plaintext.chunks(split_chunk_size) {
        let ct = cipher
            .encrypt_chunk(&bundle_id, &nonce_prefix, chunk_index, chunk)
            .expect("encrypt fuzz chunk");
        out.write_u32::<BigEndian>(u32::try_from(ct.len()).unwrap())
            .unwrap();
        out.extend_from_slice(&ct);
        chunk_index += 1;
        total_len += chunk.len() as u64;
    }

    let final_ct = cipher
        .encrypt_final_record(&bundle_id, &nonce_prefix, chunk_index, total_len)
        .expect("encrypt fuzz final record");
    out.write_u32::<BigEndian>(u32::try_from(final_ct.len()).unwrap())
        .unwrap();
    out.extend_from_slice(&final_ct);
    out
}

/// Seeds `fuzz/corpus/` for all three libFuzzer targets (`fuzz_share_header`,
/// `fuzz_payload_stream`, and `fuzz_tar_policy`) with valid and boundary inputs.
#[test]
#[ignore = "Run explicitly or from .github/workflows/fuzz.yml to seed fuzz corpora"]
fn generate_fuzz_seed_corpora() {
    let corpus_root = fuzz_corpus_root();
    let header_dir = corpus_root.join("fuzz_share_header");
    let stream_dir = corpus_root.join("fuzz_payload_stream");
    let tar_dir = corpus_root.join("fuzz_tar_policy");

    fs::create_dir_all(&header_dir).unwrap();
    fs::create_dir_all(&stream_dir).unwrap();
    fs::create_dir_all(&tar_dir).unwrap();

    // 1. Seed `fuzz_tar_policy` with valid and adversarial TAR archives.
    let valid_basic_tar = build_valid_basic_tar();
    let valid_long_pax_tar = build_valid_longlink_and_pax_tar();
    let traversal_tar = build_adversarial_traversal_tar();
    let duplicate_tar = build_adversarial_duplicate_tar();
    let symlink_tar = build_adversarial_symlink_tar();

    validate_tar_archive(&valid_basic_tar).expect("basic TAR seed must validate");
    validate_tar_archive(&valid_long_pax_tar).expect("longlink/PAX TAR seed must validate");
    assert!(tar::Archive::new(Cursor::new(&traversal_tar))
        .entries()
        .unwrap()
        .next()
        .unwrap()
        .is_ok());
    assert!(validate_tar_archive(&traversal_tar).is_err());
    assert!(validate_tar_archive(&duplicate_tar).is_err());
    assert!(validate_tar_archive(&symlink_tar).is_err());

    fs::write(tar_dir.join("valid_basic.tar"), &valid_basic_tar).unwrap();
    fs::write(tar_dir.join("valid_longlink_pax.tar"), &valid_long_pax_tar).unwrap();
    fs::write(tar_dir.join("reject_traversal.tar"), &traversal_tar).unwrap();
    fs::write(tar_dir.join("reject_duplicate.tar"), &duplicate_tar).unwrap();
    fs::write(tar_dir.join("reject_symlink.tar"), &symlink_tar).unwrap();

    // 2. Seed `fuzz_share_header` and `fuzz_payload_stream` for all three cipher suites.
    // These constants intentionally match `fuzz/fuzz_targets/fuzz_payload_stream.rs`
    // so libFuzzer begins from authenticated, decryptable streams.
    let fuzz_bundle_id = [0x11u8; 16];
    let fuzz_nonce_prefix = [0x22u8; 16];

    for (selector, (dir_name, suite)) in GOLDEN_SUITES.iter().enumerate() {
        let raw_shares = load_fixture_shares(dir_name);

        // Full frozen shares + exact header-only slices + cipher suite code string.
        for (idx, share_bytes) in raw_shares.iter().enumerate() {
            fs::write(
                header_dir.join(format!("golden_{dir_name}_part{}.ombracrx", idx + 1)),
                share_bytes,
            )
            .unwrap();
        }
        let header_len = suite.serialized_header_len();
        fs::write(
            header_dir.join(format!("header_only_{dir_name}.bin")),
            &raw_shares[0][..header_len],
        )
        .unwrap();
        fs::write(
            header_dir.join(format!("cipher_code_{dir_name}.txt")),
            suite.code().as_bytes(),
        )
        .unwrap();

        // Header-stripped frozen fixture payload (selector-prefixed for fuzz_payload_stream).
        let mut stripped_seed = Vec::with_capacity(1 + raw_shares[0].len() - header_len);
        stripped_seed.push(selector as u8);
        stripped_seed.extend_from_slice(&raw_shares[0][header_len..]);
        fs::write(
            stream_dir.join(format!("fixture_stripped_{dir_name}.bin")),
            &stripped_seed,
        )
        .unwrap();

        // Decryptable single-chunk and multi-chunk streams using fuzz_payload_stream's fixed key.
        let fuzz_key = vec![0x42u8; suite.master_key_len()];

        let single_chunk_stream = encrypt_fuzz_stream(
            *suite,
            &fuzz_key,
            fuzz_bundle_id,
            fuzz_nonce_prefix,
            &valid_basic_tar,
            valid_basic_tar.len(),
        );
        verify_payload_stream(
            Cursor::new(&single_chunk_stream),
            *suite,
            &fuzz_key,
            fuzz_bundle_id,
            fuzz_nonce_prefix,
        )
        .expect("single-chunk fuzz payload seed must verify");

        let mut single_seed = Vec::with_capacity(1 + single_chunk_stream.len());
        single_seed.push(selector as u8);
        single_seed.extend_from_slice(&single_chunk_stream);
        fs::write(
            stream_dir.join(format!("valid_single_chunk_{dir_name}.bin")),
            &single_seed,
        )
        .unwrap();

        let multi_chunk_stream = encrypt_fuzz_stream(
            *suite,
            &fuzz_key,
            fuzz_bundle_id,
            fuzz_nonce_prefix,
            &valid_long_pax_tar,
            1024,
        );
        verify_payload_stream(
            Cursor::new(&multi_chunk_stream),
            *suite,
            &fuzz_key,
            fuzz_bundle_id,
            fuzz_nonce_prefix,
        )
        .expect("multi-chunk fuzz payload seed must verify");

        let mut multi_seed = Vec::with_capacity(1 + multi_chunk_stream.len());
        multi_seed.push(selector as u8);
        multi_seed.extend_from_slice(&multi_chunk_stream);
        fs::write(
            stream_dir.join(format!("valid_multi_chunk_{dir_name}.bin")),
            &multi_seed,
        )
        .unwrap();
    }

    // Legacy v4 header seed to exercise explicit downgrade rejection in fuzz_share_header.
    let mut legacy_v4 = Vec::new();
    legacy_v4.extend_from_slice(MAGIC_BYTES);
    legacy_v4.extend_from_slice(&4u16.to_be_bytes());
    legacy_v4.extend_from_slice(&[0u8; 102]);
    fs::write(header_dir.join("legacy_v4_header.bin"), &legacy_v4).unwrap();

    println!(
        "Seeded fuzz corpora in {} (header: {}, stream: {}, tar: {})",
        corpus_root.display(),
        fs::read_dir(&header_dir).unwrap().count(),
        fs::read_dir(&stream_dir).unwrap().count(),
        fs::read_dir(&tar_dir).unwrap().count(),
    );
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
