use crate::fs_guard::{ensure_real_directory, is_symlink_or_reparse, remove_dir_no_symlinks};
use anyhow::{anyhow, Result};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HygieneArtifactKind {
    PartialShare,
    RestoreStaging,
}

impl HygieneArtifactKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PartialShare => "partial_share",
            Self::RestoreStaging => "restore_staging",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HygieneArtifact {
    pub name: String,
    pub kind: HygieneArtifactKind,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HygieneScanReport {
    pub target_dir: PathBuf,
    pub artifacts: Vec<HygieneArtifact>,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HygieneCleanReport {
    pub removed_count: usize,
    pub reclaimed_bytes: u64,
    pub skipped_count: usize,
}

pub fn is_partial_share_name(name: &str) -> bool {
    name.starts_with(".ombracrux-") && name.ends_with(".partial")
}

pub fn is_restore_staging_name(name: &str) -> bool {
    name.starts_with(".ombracrx-restore-") && name.ends_with(".tmp")
}

fn measure_dir_no_symlinks(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) {
            continue;
        }
        if meta.is_dir() {
            total = total.saturating_add(measure_dir_no_symlinks(&path));
        } else if meta.file_type().is_file() {
            total = total.saturating_add(meta.len());
        }
    }

    total
}

/// Scans `target_dir` for orphaned Ombracrux crash artifacts (`.ombracrux-*.partial`
/// files and `.ombracrx-restore-*.tmp` directories) while skipping symlinks and
/// leaving completed `.ombracrx` shares and user files untouched.
pub fn scan_hygiene_dir(target_dir: &Path) -> Result<HygieneScanReport> {
    ensure_real_directory(target_dir, "hygiene target folder")
        .map_err(|error| anyhow!("{error}"))?;

    let entries =
        fs::read_dir(target_dir).map_err(|error| anyhow!("Cannot read target folder: {error}"))?;

    let mut artifacts = Vec::new();
    let mut total_bytes = 0u64;

    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) {
            continue;
        }

        let name = entry.file_name().to_string_lossy().into_owned();

        if meta.file_type().is_file() && is_partial_share_name(&name) {
            let size = meta.len();
            total_bytes = total_bytes.saturating_add(size);
            artifacts.push(HygieneArtifact {
                name,
                kind: HygieneArtifactKind::PartialShare,
                size_bytes: size,
            });
        } else if meta.is_dir() && is_restore_staging_name(&name) {
            let size = measure_dir_no_symlinks(&path);
            total_bytes = total_bytes.saturating_add(size);
            artifacts.push(HygieneArtifact {
                name,
                kind: HygieneArtifactKind::RestoreStaging,
                size_bytes: size,
            });
        }
    }

    artifacts.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(HygieneScanReport {
        target_dir: target_dir.to_path_buf(),
        artifacts,
        total_bytes,
    })
}

/// Removes only verified orphaned Ombracrux temporary artifacts in `target_dir`,
/// refusing to follow symlinks or touch any legitimate user or share files.
pub fn clean_hygiene_dir(target_dir: &Path) -> Result<HygieneCleanReport> {
    ensure_real_directory(target_dir, "hygiene target folder")
        .map_err(|error| anyhow!("{error}"))?;

    let entries =
        fs::read_dir(target_dir).map_err(|error| anyhow!("Cannot read target folder: {error}"))?;

    let mut removed_count = 0usize;
    let mut reclaimed_bytes = 0u64;
    let mut skipped_count = 0usize;

    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();

        let is_partial = is_partial_share_name(&name);
        let is_staging = is_restore_staging_name(&name);
        if !is_partial && !is_staging {
            continue;
        }

        let Ok(meta) = fs::symlink_metadata(&path) else {
            skipped_count += 1;
            continue;
        };

        if is_symlink_or_reparse(&meta) {
            skipped_count += 1;
            continue;
        }

        if is_partial && meta.file_type().is_file() {
            let size = meta.len();
            match fs::remove_file(&path) {
                Ok(()) => {
                    removed_count += 1;
                    reclaimed_bytes = reclaimed_bytes.saturating_add(size);
                }
                Err(_) => skipped_count += 1,
            }
        } else if is_staging && meta.is_dir() {
            let size = measure_dir_no_symlinks(&path);
            match remove_dir_no_symlinks(&path) {
                Ok(()) => {
                    removed_count += 1;
                    reclaimed_bytes = reclaimed_bytes.saturating_add(size);
                }
                Err(_) => skipped_count += 1,
            }
        } else {
            skipped_count += 1;
        }
    }

    Ok(HygieneCleanReport {
        removed_count,
        reclaimed_bytes,
        skipped_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn hygiene_scan_and_clean_only_removes_ombracrux_temp_artifacts() {
        let temp = tempdir().unwrap();
        let dir = temp.path();

        let good_share = dir.join("Vault.part1.ombracrx");
        let user_file = dir.join("notes.txt");
        let user_dir = dir.join("my_folder");
        fs::write(&good_share, b"valid encrypted share").unwrap();
        fs::write(&user_file, b"important user notes").unwrap();
        fs::create_dir(&user_dir).unwrap();
        fs::write(user_dir.join("keep.dat"), b"keep").unwrap();

        let orphan_partial = dir.join(".ombracrux-abc123.partial");
        let orphan_staging = dir.join(".ombracrx-restore-deadbeef.tmp");
        fs::write(&orphan_partial, vec![0u8; 512]).unwrap();
        fs::create_dir(&orphan_staging).unwrap();
        fs::write(orphan_staging.join("partial_plain.txt"), vec![1u8; 1024]).unwrap();

        let scan = scan_hygiene_dir(dir).unwrap();
        assert_eq!(scan.artifacts.len(), 2);
        assert_eq!(scan.total_bytes, 1536);

        let clean = clean_hygiene_dir(dir).unwrap();
        assert_eq!(clean.removed_count, 2);
        assert_eq!(clean.reclaimed_bytes, 1536);
        assert_eq!(clean.skipped_count, 0);

        assert!(!orphan_partial.exists());
        assert!(!orphan_staging.exists());
        assert!(good_share.exists());
        assert!(user_file.exists());
        assert!(user_dir.join("keep.dat").exists());
    }

    #[cfg(unix)]
    #[test]
    fn hygiene_skips_symlinks_masquerading_as_temp_artifacts() {
        use std::os::unix::fs::symlink;

        let temp = tempdir().unwrap();
        let dir = temp.path().join("scan_target");
        let outside = temp.path().join("outside_secret.txt");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&outside, b"must never be deleted").unwrap();

        let fake_partial = dir.join(".ombracrux-symlink.partial");
        symlink(&outside, &fake_partial).unwrap();

        let scan = scan_hygiene_dir(&dir).unwrap();
        assert!(scan.artifacts.is_empty());

        let clean = clean_hygiene_dir(&dir).unwrap();
        assert_eq!(clean.removed_count, 0);
        assert_eq!(clean.skipped_count, 1);
        assert!(outside.exists());
        assert!(fs::symlink_metadata(&fake_partial).is_ok());
    }
}
