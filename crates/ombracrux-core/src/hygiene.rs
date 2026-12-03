use crate::fs_guard::{
    ensure_real_directory, is_symlink_or_reparse, open_verified_lock_file, path_entry_exists,
    remove_dir_no_symlinks, try_open_existing_verified_lock_file,
};
use anyhow::{anyhow, Result};
use std::fs::{self, File, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

/// Hidden lock file used to coordinate active split/restore jobs (shared OS
/// lock) with Workspace Hygiene cleanup (non-blocking exclusive lock).
/// Automatically unlinked when the final holder exits using an inode-verified
/// protocol on Unix and exclusive `FILE_FLAG_DELETE_ON_CLOSE` on Windows.
pub const HYGIENE_LOCK_FILE_NAME: &str = ".ombracrux-hygiene.lock";

const MAX_LOCK_ACQUIRE_ATTEMPTS: usize = 32;

#[cfg(unix)]
fn unix_lock_matches_path(file: &File, lock_path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;

    let open_meta = file.metadata()?;
    match fs::symlink_metadata(lock_path) {
        Ok(path_meta) => {
            if is_symlink_or_reparse(&path_meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Refusing to use symlink at hygiene lock path: {}",
                        lock_path.display()
                    ),
                ));
            }
            Ok(open_meta.dev() == path_meta.dev() && open_meta.ino() == path_meta.ino())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(windows)]
fn try_remove_unused_lock_file_windows(lock_path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;

    const DELETE: u32 = 0x0001_0000;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    let Ok(meta) = fs::symlink_metadata(lock_path) else {
        return false;
    };
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return false;
    }

    // Opening with `share_mode(0)` succeeds ONLY if no other process or thread
    // currently holds an open handle to the lock file. `FILE_FLAG_DELETE_ON_CLOSE`
    // then deletes the file atomically when this handle drops.
    fs::OpenOptions::new()
        .access_mode(DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(lock_path)
        .is_ok()
}

#[derive(Debug)]
pub struct DirectoryHygieneLock {
    lock_path: PathBuf,
    file: Option<File>,
    #[cfg_attr(not(unix), allow(dead_code))]
    exclusive: bool,
}

impl DirectoryHygieneLock {
    /// Acquires a shared OS-backed advisory lock on `target_dir/.ombracrux-hygiene.lock`.
    /// Multiple split or restore operations can hold shared locks simultaneously,
    /// while preventing Workspace Hygiene from acquiring an exclusive cleanup lock.
    pub fn acquire_shared(target_dir: &Path) -> Result<Self> {
        ensure_real_directory(target_dir, "output directory")
            .map_err(|error| anyhow!("{error}"))?;

        let lock_path = target_dir.join(HYGIENE_LOCK_FILE_NAME);

        for _ in 0..MAX_LOCK_ACQUIRE_ATTEMPTS {
            let file = open_verified_lock_file(&lock_path).map_err(|error| {
                anyhow!(
                    "Cannot open hygiene coordination lock {}: {error}",
                    lock_path.display()
                )
            })?;

            file.lock_shared().map_err(|error| {
                anyhow!(
                    "Failed to acquire shared hygiene lock {}: {error}",
                    lock_path.display()
                )
            })?;

            #[cfg(unix)]
            {
                match unix_lock_matches_path(&file, &lock_path) {
                    Ok(true) => {}
                    Ok(false) => {
                        let _ = file.unlock();
                        continue;
                    }
                    Err(error) => {
                        let _ = file.unlock();
                        return Err(anyhow!(
                            "Cannot verify hygiene coordination lock {}: {error}",
                            lock_path.display()
                        ));
                    }
                }
            }

            return Ok(Self {
                lock_path,
                file: Some(file),
                exclusive: false,
            });
        }

        Err(anyhow!(
            "Could not stabilize shared hygiene coordination lock {}",
            lock_path.display()
        ))
    }

    /// Attempts to acquire a non-blocking exclusive OS-backed lock on
    /// `target_dir/.ombracrux-hygiene.lock`. Returns `Ok(None)` if any active
    /// split, restore, or cleanup operation currently holds a lock.
    pub fn try_acquire_exclusive(target_dir: &Path) -> Result<Option<Self>> {
        ensure_real_directory(target_dir, "hygiene target folder")
            .map_err(|error| anyhow!("{error}"))?;

        let lock_path = target_dir.join(HYGIENE_LOCK_FILE_NAME);

        for _ in 0..MAX_LOCK_ACQUIRE_ATTEMPTS {
            let file = open_verified_lock_file(&lock_path).map_err(|error| {
                anyhow!(
                    "Cannot open hygiene coordination lock {}: {error}",
                    lock_path.display()
                )
            })?;

            match file.try_lock() {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        match unix_lock_matches_path(&file, &lock_path) {
                            Ok(true) => {}
                            Ok(false) => {
                                let _ = file.unlock();
                                continue;
                            }
                            Err(error) => {
                                let _ = file.unlock();
                                return Err(anyhow!(
                                    "Cannot verify hygiene coordination lock {}: {error}",
                                    lock_path.display()
                                ));
                            }
                        }
                    }

                    return Ok(Some(Self {
                        lock_path,
                        file: Some(file),
                        exclusive: true,
                    }));
                }
                Err(TryLockError::WouldBlock) => return Ok(None),
                Err(TryLockError::Error(error)) => {
                    return Err(anyhow!(
                        "Failed to acquire exclusive hygiene lock {}: {error}",
                        lock_path.display()
                    ));
                }
            }
        }

        Err(anyhow!(
            "Could not stabilize exclusive hygiene coordination lock {}",
            lock_path.display()
        ))
    }
}

impl Drop for DirectoryHygieneLock {
    fn drop(&mut self) {
        let Some(file) = self.file.take() else {
            return;
        };

        #[cfg(unix)]
        {
            let can_unlink = if self.exclusive {
                true
            } else {
                // Non-blocking upgrade succeeds only when no other handle holds a lock.
                file.try_lock().is_ok()
            };

            if can_unlink {
                if let Ok(true) = unix_lock_matches_path(&file, &self.lock_path) {
                    let _ = fs::remove_file(&self.lock_path);
                }
            }

            let _ = file.unlock();
            drop(file);
        }

        #[cfg(windows)]
        {
            let _ = file.unlock();
            drop(file);
            let _ = try_remove_unused_lock_file_windows(&self.lock_path);
        }

        #[cfg(not(any(unix, windows)))]
        {
            let _ = file.unlock();
            drop(file);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HygieneArtifactKind {
    PartialShare,
    RestoreStaging,
    HygieneLock,
}

impl HygieneArtifactKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PartialShare => "partial_share",
            Self::RestoreStaging => "restore_staging",
            Self::HygieneLock => "hygiene_lock",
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
    pub active_operation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HygieneCleanReport {
    pub removed_count: usize,
    pub reclaimed_bytes: u64,
    pub skipped_count: usize,
    pub active_operation: bool,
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

fn count_candidate_artifacts(target_dir: &Path) -> Result<usize> {
    let entries =
        fs::read_dir(target_dir).map_err(|error| anyhow!("Cannot read target folder: {error}"))?;

    let mut count = 0usize;
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_partial_share_name(&name) || is_restore_staging_name(&name) {
            count += 1;
        }
    }

    Ok(count)
}

fn probe_active_operation(target_dir: &Path) -> Result<bool> {
    let lock_path = target_dir.join(HYGIENE_LOCK_FILE_NAME);
    match try_open_existing_verified_lock_file(&lock_path).map_err(|error| anyhow!("{error}"))? {
        None => Ok(false),
        Some(file) => match file.try_lock() {
            Ok(()) => {
                let _ = file.unlock();
                Ok(false)
            }
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Error(error)) => Err(anyhow!(
                "Cannot probe hygiene coordination lock {}: {error}",
                lock_path.display()
            )),
        },
    }
}

/// Scans `target_dir` for orphaned Ombracrux crash artifacts (`.ombracrux-*.partial`
/// files, `.ombracrx-restore-*.tmp` directories, and stale `.ombracrux-hygiene.lock`
/// files) while skipping symlinks, probing whether an active Ombracrux operation
/// currently holds the directory lock, and leaving completed `.ombracrx` shares
/// and user files untouched.
pub fn scan_hygiene_dir(target_dir: &Path) -> Result<HygieneScanReport> {
    ensure_real_directory(target_dir, "hygiene target folder")
        .map_err(|error| anyhow!("{error}"))?;

    let active_operation = probe_active_operation(target_dir)?;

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
        } else if !active_operation && meta.file_type().is_file() && name == HYGIENE_LOCK_FILE_NAME
        {
            let size = meta.len();
            total_bytes = total_bytes.saturating_add(size);
            artifacts.push(HygieneArtifact {
                name,
                kind: HygieneArtifactKind::HygieneLock,
                size_bytes: size,
            });
        }
    }

    artifacts.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(HygieneScanReport {
        target_dir: target_dir.to_path_buf(),
        artifacts,
        total_bytes,
        active_operation,
    })
}

/// Removes only verified orphaned Ombracrux temporary artifacts and stale
/// coordination lock files in `target_dir` while holding a non-blocking
/// exclusive directory coordination lock.
/// If another split, restore, or clean operation currently holds a lock on the
/// directory, no artifacts are deleted and `active_operation` is reported as `true`.
pub fn clean_hygiene_dir(target_dir: &Path) -> Result<HygieneCleanReport> {
    ensure_real_directory(target_dir, "hygiene target folder")
        .map_err(|error| anyhow!("{error}"))?;

    let lock_path = target_dir.join(HYGIENE_LOCK_FILE_NAME);
    let lock_exists = path_entry_exists(&lock_path)
        .map_err(|error| anyhow!("Cannot inspect hygiene lock path: {error}"))?;
    let stale_lock_size = if lock_exists {
        fs::symlink_metadata(&lock_path)
            .ok()
            .filter(|m| !is_symlink_or_reparse(m) && m.file_type().is_file())
            .map(|m| m.len())
            .unwrap_or(0)
    } else {
        0
    };

    // Avoid creating a lock file in clean directories that have never hosted
    // an Ombracrux operation or temporary artifact.
    if !lock_exists && count_candidate_artifacts(target_dir)? == 0 {
        return Ok(HygieneCleanReport {
            removed_count: 0,
            reclaimed_bytes: 0,
            skipped_count: 0,
            active_operation: false,
        });
    }

    let Some(exclusive_guard) = DirectoryHygieneLock::try_acquire_exclusive(target_dir)? else {
        let skipped_count = count_candidate_artifacts(target_dir)?;
        return Ok(HygieneCleanReport {
            removed_count: 0,
            reclaimed_bytes: 0,
            skipped_count,
            active_operation: true,
        });
    };

    // Always re-enumerate entries fresh while holding the exclusive lock.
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

    // Release and unlink the coordination lock file cleanly.
    drop(exclusive_guard);

    if lock_exists && !path_entry_exists(&lock_path).unwrap_or(true) {
        removed_count += 1;
        reclaimed_bytes = reclaimed_bytes.saturating_add(stale_lock_size);
    }

    Ok(HygieneCleanReport {
        removed_count,
        reclaimed_bytes,
        skipped_count,
        active_operation: false,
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
        assert!(!scan.active_operation);
        assert_eq!(scan.artifacts.len(), 2);
        assert_eq!(scan.total_bytes, 1536);

        let clean = clean_hygiene_dir(dir).unwrap();
        assert!(!clean.active_operation);
        assert_eq!(clean.removed_count, 2);
        assert_eq!(clean.reclaimed_bytes, 1536);
        assert_eq!(clean.skipped_count, 0);

        assert!(!orphan_partial.exists());
        assert!(!orphan_staging.exists());
        assert!(!dir.join(HYGIENE_LOCK_FILE_NAME).exists());
        assert!(good_share.exists());
        assert!(user_file.exists());
        assert!(user_dir.join("keep.dat").exists());
    }

    #[test]
    fn hygiene_clean_does_not_create_lockfile_in_already_clean_directory() {
        let temp = tempdir().unwrap();
        let dir = temp.path();
        fs::write(dir.join("Vault.part1.ombracrx"), b"completed share").unwrap();

        let scan = scan_hygiene_dir(dir).unwrap();
        assert!(!scan.active_operation);
        assert!(scan.artifacts.is_empty());
        assert!(!dir.join(HYGIENE_LOCK_FILE_NAME).exists());

        let clean = clean_hygiene_dir(dir).unwrap();
        assert!(!clean.active_operation);
        assert_eq!(clean.removed_count, 0);
        assert_eq!(clean.skipped_count, 0);
        assert!(!dir.join(HYGIENE_LOCK_FILE_NAME).exists());
    }

    #[test]
    fn hygiene_detects_and_removes_stale_lockfile() {
        let temp = tempdir().unwrap();
        let dir = temp.path();
        let stale_lock = dir.join(HYGIENE_LOCK_FILE_NAME);
        fs::write(&stale_lock, b"").unwrap();

        let scan = scan_hygiene_dir(dir).unwrap();
        assert!(!scan.active_operation);
        assert_eq!(scan.artifacts.len(), 1);
        assert_eq!(scan.artifacts[0].kind, HygieneArtifactKind::HygieneLock);
        assert_eq!(scan.artifacts[0].name, HYGIENE_LOCK_FILE_NAME);

        let clean = clean_hygiene_dir(dir).unwrap();
        assert!(!clean.active_operation);
        assert_eq!(clean.removed_count, 1);
        assert_eq!(clean.skipped_count, 0);
        assert!(!stale_lock.exists());

        let rescan = scan_hygiene_dir(dir).unwrap();
        assert!(!rescan.active_operation);
        assert!(rescan.artifacts.is_empty());
    }

    #[test]
    fn hygiene_skips_cleanup_while_shared_operation_lock_is_held() {
        let temp = tempdir().unwrap();
        let dir = temp.path();

        let active_partial = dir.join(".ombracrux-live.partial");
        let active_staging = dir.join(".ombracrx-restore-live1234.tmp");
        fs::write(&active_partial, vec![0u8; 512]).unwrap();
        fs::create_dir(&active_staging).unwrap();
        fs::write(active_staging.join("in_flight.bin"), vec![2u8; 1024]).unwrap();

        // Two concurrent shared operation locks must coexist without blocking each other.
        let lock_a = DirectoryHygieneLock::acquire_shared(dir).unwrap();
        let lock_b = DirectoryHygieneLock::acquire_shared(dir).unwrap();

        let scan_busy = scan_hygiene_dir(dir).unwrap();
        assert!(scan_busy.active_operation);
        assert_eq!(scan_busy.artifacts.len(), 2);

        let clean_busy = clean_hygiene_dir(dir).unwrap();
        assert!(clean_busy.active_operation);
        assert_eq!(clean_busy.removed_count, 0);
        assert_eq!(clean_busy.reclaimed_bytes, 0);
        assert_eq!(clean_busy.skipped_count, 2);
        assert!(active_partial.exists());
        assert!(active_staging.exists());

        // Releasing only one of the two shared locks must still block cleanup.
        drop(lock_a);
        assert!(dir.join(HYGIENE_LOCK_FILE_NAME).exists());
        let clean_still_busy = clean_hygiene_dir(dir).unwrap();
        assert!(clean_still_busy.active_operation);
        assert_eq!(clean_still_busy.removed_count, 0);
        assert!(active_partial.exists());
        assert!(active_staging.exists());

        // Once all shared operation locks are released, the lock file cleans up
        // automatically and Hygiene removes the remaining temp artifacts.
        drop(lock_b);
        assert!(!dir.join(HYGIENE_LOCK_FILE_NAME).exists());

        let scan_free = scan_hygiene_dir(dir).unwrap();
        assert!(!scan_free.active_operation);

        let clean_free = clean_hygiene_dir(dir).unwrap();
        assert!(!clean_free.active_operation);
        assert_eq!(clean_free.removed_count, 2);
        assert_eq!(clean_free.reclaimed_bytes, 1536);
        assert_eq!(clean_free.skipped_count, 0);
        assert!(!active_partial.exists());
        assert!(!active_staging.exists());
        assert!(!dir.join(HYGIENE_LOCK_FILE_NAME).exists());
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
        assert!(!scan.active_operation);
        assert!(scan.artifacts.is_empty());

        let clean = clean_hygiene_dir(&dir).unwrap();
        assert!(!clean.active_operation);
        assert_eq!(clean.removed_count, 0);
        assert_eq!(clean.skipped_count, 1);
        assert!(outside.exists());
        assert!(fs::symlink_metadata(&fake_partial).is_ok());
        assert!(!dir.join(HYGIENE_LOCK_FILE_NAME).exists());
    }

    #[cfg(unix)]
    #[test]
    fn hygiene_rejects_symlink_at_lockfile_path() {
        use std::os::unix::fs::symlink;

        let temp = tempdir().unwrap();
        let dir = temp.path().join("target");
        let outside = temp.path().join("outside_lock_target.txt");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&outside, b"do not touch").unwrap();

        symlink(&outside, dir.join(HYGIENE_LOCK_FILE_NAME)).unwrap();

        assert!(DirectoryHygieneLock::acquire_shared(&dir).is_err());
        assert!(scan_hygiene_dir(&dir).is_err());
        assert!(clean_hygiene_dir(&dir).is_err());
        assert!(outside.exists());
    }
}
