use ombracrux_core::format::{CipherSuite, ShareHeader};
use ombracrux_core::hygiene::{DirectoryHygieneLock, HYGIENE_LOCK_FILE_NAME};
use ombracrux_core::shares::reconstruct_key;
use ombracrux_core::verify::verify_payload_stream;

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::tempdir;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_ombracrux-cli");

fn find_only_restored_dir(root: &Path) -> PathBuf {
    let entries: Vec<PathBuf> = fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|path| {
            path.file_name().and_then(|name| name.to_str()) != Some(HYGIENE_LOCK_FILE_NAME)
        })
        .collect();
    assert_eq!(entries.len(), 1, "Expected exactly one restored directory");
    assert!(entries[0].is_dir());
    assert!(entries[0]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("Ombracrux-Restored-"));
    entries[0].clone()
}

#[test]
fn cli_split_inspect_verify_restore_and_core_interop_all_ciphers() {
    let suites = [
        ("xchacha20", CipherSuite::XChaCha20Poly1305),
        ("aes256gcmsiv", CipherSuite::Aes256GcmSiv),
        ("cascaded", CipherSuite::CascadedXChaChaAes256GcmSiv),
    ];

    for (cipher_arg, expected_suite) in suites {
        let temp = tempdir().unwrap();
        let src = temp.path().join("source");
        let out = temp.path().join("shares");
        let restored_root = temp.path().join("restored");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::create_dir_all(&out).unwrap();
        fs::create_dir_all(&restored_root).unwrap();

        fs::write(src.join("hello.txt"), b"Ombracrux CLI interop payload").unwrap();
        fs::write(src.join("nested").join("bytes.bin"), [10u8, 20, 30, 250]).unwrap();
        fs::write(src.join("empty.dat"), b"").unwrap();

        // 1. CLI split (2-of-3) with manifest export
        let split_out = Command::new(CLI_BIN)
            .args([
                "split",
                "--input",
                src.to_str().unwrap(),
                "--output",
                out.to_str().unwrap(),
                "--name",
                "CliVault",
                "--threshold",
                "2",
                "--shares",
                "3",
                "--cipher",
                cipher_arg,
                "--manifest",
            ])
            .output()
            .unwrap();
        assert!(
            split_out.status.success(),
            "split failed for {cipher_arg}: {}",
            String::from_utf8_lossy(&split_out.stderr)
        );

        let part1 = out.join("CliVault.part1.ombracrx");
        let part3 = out.join("CliVault.part3.ombracrx");
        assert!(part1.exists());
        assert!(part3.exists());
        assert!(out.join("CliVault.manifest.json").exists());
        assert!(out.join("CliVault.recovery-card.html").exists());

        // 2. Core library interop check on CLI-generated shares (#1 and #3)
        let mut f1 = File::open(&part1).unwrap();
        let mut f3 = File::open(&part3).unwrap();
        let h1 = ShareHeader::read_from(&mut f1).unwrap();
        let h3 = ShareHeader::read_from(&mut f3).unwrap();
        assert_eq!(h1.cipher_suite, expected_suite);
        let key = reconstruct_key(
            &[&h1.ssss_share_data, &h3.ssss_share_data],
            2,
            expected_suite.master_key_len(),
        )
        .unwrap();
        h1.verify_auth(&key).unwrap();
        h3.verify_auth(&key).unwrap();
        let core_report = verify_payload_stream(
            &mut f1,
            expected_suite,
            &key,
            h1.bundle_id,
            h1.base_nonce_prefix,
        )
        .unwrap();
        assert_eq!(core_report.files_verified, 3);

        // 3. CLI inspect --json
        let inspect_out = Command::new(CLI_BIN)
            .args([
                "inspect",
                "--json",
                part1.to_str().unwrap(),
                part3.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(inspect_out.status.success());
        let parsed: serde_json::Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
        assert_eq!(parsed["format_version"], 5);
        assert_eq!(parsed["cipher_suite"], expected_suite.code());
        assert_eq!(parsed["meets_threshold"], true);
        assert_eq!(parsed["share_indices"], serde_json::json!([1, 3]));

        // 4. CLI verify (dry run)
        let verify_out = Command::new(CLI_BIN)
            .args(["verify", part1.to_str().unwrap(), part3.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            verify_out.status.success(),
            "verify failed: {}",
            String::from_utf8_lossy(&verify_out.stderr)
        );
        assert!(String::from_utf8_lossy(&verify_out.stdout).contains("100% Intact"));

        // 5. CLI restore
        let restore_out = Command::new(CLI_BIN)
            .args([
                "restore",
                "--output",
                restored_root.to_str().unwrap(),
                part1.to_str().unwrap(),
                part3.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            restore_out.status.success(),
            "restore failed: {}",
            String::from_utf8_lossy(&restore_out.stderr)
        );

        let restored = find_only_restored_dir(&restored_root);
        assert_eq!(
            fs::read(restored.join("hello.txt")).unwrap(),
            b"Ombracrux CLI interop payload"
        );
        assert_eq!(
            fs::read(restored.join("nested").join("bytes.bin")).unwrap(),
            [10u8, 20, 30, 250]
        );
        assert_eq!(fs::read(restored.join("empty.dat")).unwrap(), b"");
    }
}

#[test]
fn cli_verifies_and_restores_frozen_v5_golden_fixtures() {
    let fixtures_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/ombracrux-core/tests/fixtures/v5");
    let expected_beta: Vec<u8> = (0u8..=255u8).collect();

    for dir_name in ["xchacha20", "aes256gcmsiv", "cascaded"] {
        let suite_dir = fixtures_root.join(dir_name);
        let p1 = suite_dir.join("golden.part1.ombracrx");
        let p2 = suite_dir.join("golden.part2.ombracrx");

        let verify = Command::new(CLI_BIN)
            .args(["verify", p1.to_str().unwrap(), p2.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            verify.status.success(),
            "CLI failed to verify golden fixture {dir_name}: {}",
            String::from_utf8_lossy(&verify.stderr)
        );

        let temp = tempdir().unwrap();
        let restore = Command::new(CLI_BIN)
            .args([
                "restore",
                "--output",
                temp.path().to_str().unwrap(),
                p1.to_str().unwrap(),
                p2.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            restore.status.success(),
            "CLI failed to restore golden fixture {dir_name}: {}",
            String::from_utf8_lossy(&restore.stderr)
        );

        let restored = find_only_restored_dir(temp.path());
        assert_eq!(
            fs::read(restored.join("alpha.txt")).unwrap(),
            b"Ombracrux v5 frozen golden fixture payload\n"
        );
        assert_eq!(
            fs::read(restored.join("nested").join("beta.bin")).unwrap(),
            expected_beta
        );
        assert_eq!(fs::read(restored.join("empty.dat")).unwrap(), b"");
    }
}

#[test]
fn cli_restore_fails_over_when_first_share_payload_is_corrupted() {
    let temp = tempdir().unwrap();
    let src = temp.path().join("src");
    let shares_dir = temp.path().join("shares");
    let restore_dir = temp.path().join("restored");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&shares_dir).unwrap();
    fs::create_dir_all(&restore_dir).unwrap();
    fs::write(src.join("resilient.txt"), b"cli failover works").unwrap();

    let split = Command::new(CLI_BIN)
        .args([
            "split",
            "-i",
            src.to_str().unwrap(),
            "-o",
            shares_dir.to_str().unwrap(),
            "-n",
            "Failover",
            "-t",
            "2",
            "-s",
            "3",
            "-c",
            "cascaded",
        ])
        .output()
        .unwrap();
    assert!(split.status.success());

    let p1 = shares_dir.join("Failover.part1.ombracrx");
    let p2 = shares_dir.join("Failover.part2.ombracrx");
    let p3 = shares_dir.join("Failover.part3.ombracrx");

    // Corrupt payload byte in Share #1 while leaving its header intact
    let mut bytes = fs::read(&p1).unwrap();
    let idx = bytes.len() - 5;
    bytes[idx] ^= 0xFF;
    fs::write(&p1, &bytes).unwrap();

    // Verify must catch corruption on Share #1
    let verify = Command::new(CLI_BIN)
        .args(["verify", p1.to_str().unwrap(), p2.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!verify.status.success());

    // Restore must automatically fail over from Share #1 to Share #2
    let restore = Command::new(CLI_BIN)
        .args([
            "restore",
            "-o",
            restore_dir.to_str().unwrap(),
            p1.to_str().unwrap(),
            p2.to_str().unwrap(),
            p3.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        restore.status.success(),
        "CLI failover restore failed: {}",
        String::from_utf8_lossy(&restore.stderr)
    );
    assert!(String::from_utf8_lossy(&restore.stdout).contains("Share #2"));

    let restored = find_only_restored_dir(&restore_dir);
    assert_eq!(
        fs::read(restored.join("resilient.txt")).unwrap(),
        b"cli failover works"
    );
}

#[test]
fn cli_clean_hygiene_and_output_inside_source_guard() {
    let temp = tempdir().unwrap();
    let dir = temp.path().join("workspace");
    let nested_out = dir.join("inside_src");
    fs::create_dir_all(&nested_out).unwrap();

    // 1. Output inside source directory must be rejected
    let bad_split = Command::new(CLI_BIN)
        .args([
            "split",
            "-i",
            dir.to_str().unwrap(),
            "-o",
            nested_out.to_str().unwrap(),
            "-t",
            "2",
            "-s",
            "3",
        ])
        .output()
        .unwrap();
    assert!(!bad_split.status.success());
    assert!(String::from_utf8_lossy(&bad_split.stderr).contains("outside the source"));

    // 2. Hygiene dry-run and real cleanup
    let real_share = dir.join("Safe.part1.ombracrx");
    let orphan_partial = dir.join(".ombracrux-crash1.partial");
    let orphan_staging = dir.join(".ombracrx-restore-crash2.tmp");
    fs::write(&real_share, b"keep").unwrap();
    fs::write(&orphan_partial, b"partial").unwrap();
    fs::create_dir(&orphan_staging).unwrap();
    fs::write(orphan_staging.join("leaked.txt"), b"partial plain").unwrap();

    let dry_run = Command::new(CLI_BIN)
        .args(["clean", "--dir", dir.to_str().unwrap(), "--dry-run"])
        .output()
        .unwrap();
    assert!(dry_run.status.success());
    assert!(orphan_partial.exists());
    assert!(orphan_staging.exists());

    let clean = Command::new(CLI_BIN)
        .args(["clean", "--dir", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(clean.status.success());
    assert!(!orphan_partial.exists());
    assert!(!orphan_staging.exists());
    assert!(real_share.exists());
}

#[test]
fn cli_clean_respects_cross_process_active_operation_lock() {
    let temp = tempdir().unwrap();
    let dir = temp.path().join("active_workspace");
    fs::create_dir_all(&dir).unwrap();

    let real_share = dir.join("Done.part1.ombracrx");
    let active_partial = dir.join(".ombracrux-inflight.partial");
    let active_staging = dir.join(".ombracrx-restore-inflight.tmp");
    fs::write(&real_share, b"completed").unwrap();
    fs::write(&active_partial, b"active write").unwrap();
    fs::create_dir(&active_staging).unwrap();
    fs::write(active_staging.join("live.bin"), b"live restore").unwrap();

    // Parent process holds a shared lock simulating an active GUI/CLI split or restore.
    let active_lock = DirectoryHygieneLock::acquire_shared(&dir).unwrap();

    // Separate OS child process dry-run must report directory in use.
    let dry_busy = Command::new(CLI_BIN)
        .args(["clean", "--dir", dir.to_str().unwrap(), "--dry-run"])
        .output()
        .unwrap();
    assert!(dry_busy.status.success());
    assert!(
        String::from_utf8_lossy(&dry_busy.stdout).contains("Directory in use"),
        "Expected busy notice in dry-run output: {}",
        String::from_utf8_lossy(&dry_busy.stdout)
    );

    // Separate OS child process clean must skip deletion completely while lock is held.
    let clean_busy = Command::new(CLI_BIN)
        .args(["clean", "--dir", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(clean_busy.status.success());
    assert!(
        String::from_utf8_lossy(&clean_busy.stdout).contains("Skipped cleanup"),
        "Expected skipped notice while active lock is held: {}",
        String::from_utf8_lossy(&clean_busy.stdout)
    );
    assert!(active_partial.exists());
    assert!(active_staging.exists());
    assert!(real_share.exists());

    // Once the active operation releases its lock, child process clean removes abandoned files.
    drop(active_lock);

    let clean_after = Command::new(CLI_BIN)
        .args(["clean", "--dir", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(clean_after.status.success());
    assert!(
        String::from_utf8_lossy(&clean_after.stdout).contains("Removed 2 orphaned artifact(s)"),
        "Expected cleanup after lock release: {}",
        String::from_utf8_lossy(&clean_after.stdout)
    );
    assert!(!active_partial.exists());
    assert!(!active_staging.exists());
    assert!(real_share.exists());
}
