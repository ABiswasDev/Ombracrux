use super::{ensure_real_directory, is_symlink_or_reparse, platform};
use rayon::prelude::*;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

const FILE_SYNC_BATCH_SIZE: usize = 256;

/// Outcome of an individual file or directory durability flush.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncStatus {
    Synced,
    Unsupported,
    Skipped,
}

/// Aggregated durability outcome across file flushes and directory metadata syncs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DurabilityReport {
    pub files_synced: usize,
    pub files_unsupported: usize,
    pub files_skipped: usize,
    pub dirs_synced: usize,
    pub dirs_unsupported: usize,
    pub dirs_skipped: usize,
    pub errors: Vec<String>,
}

impl DurabilityReport {
    pub fn record_file(&mut self, status: SyncStatus) {
        match status {
            SyncStatus::Synced => self.files_synced += 1,
            SyncStatus::Unsupported => self.files_unsupported += 1,
            SyncStatus::Skipped => self.files_skipped += 1,
        }
    }

    pub fn record_dir(&mut self, status: SyncStatus) {
        match status {
            SyncStatus::Synced => self.dirs_synced += 1,
            SyncStatus::Unsupported => self.dirs_unsupported += 1,
            SyncStatus::Skipped => self.dirs_skipped += 1,
        }
    }

    pub fn record_error(&mut self, error: String) {
        self.errors.push(error);
    }

    pub fn has_errors(&self) -> bool {
        !self.errors.is_empty()
    }

    pub fn is_fully_synced(&self) -> bool {
        self.errors.is_empty()
            && self.files_unsupported == 0
            && self.files_skipped == 0
            && self.dirs_unsupported == 0
            && self.dirs_skipped == 0
    }

    /// Formats a human-readable durability notice whenever any sync failed,
    /// was skipped, or was unsupported by the platform/filesystem. Returns
    /// `None` only when every attempted file and directory sync succeeded.
    pub fn format_notice(&self, published_summary: &str) -> Option<String> {
        if self.is_fully_synced() {
            return None;
        }

        let mut details = Vec::new();
        if !self.errors.is_empty() {
            details.push(format!("sync error(s): {}", self.errors.join("; ")));
        }
        if self.files_skipped > 0 {
            details.push(format!(
                "{} read-only file sync(s) skipped by platform rules",
                self.files_skipped
            ));
        }
        if self.files_unsupported > 0 {
            details.push(format!(
                "{} file sync(s) unsupported by filesystem",
                self.files_unsupported
            ));
        }
        if self.dirs_unsupported > 0 {
            details.push(format!(
                "{} directory metadata sync(s) unsupported by platform/filesystem",
                self.dirs_unsupported
            ));
        }
        if self.dirs_skipped > 0 {
            details.push(format!(
                "{} directory metadata sync(s) skipped",
                self.dirs_skipped
            ));
        }

        if self.has_errors() {
            Some(format!(
                "{published_summary}, but durability sync failed ({}).",
                details.join("; ")
            ))
        } else {
            Some(format!(
                "{published_summary}; full power-loss durability could not be confirmed ({}).",
                details.join("; ")
            ))
        }
    }
}

/// Flushes directory metadata to durable storage on Unix so newly created or
/// renamed entries survive sudden power loss.
///
/// Explicitly returns `SyncStatus::Synced` when `fsync` succeeds and
/// `SyncStatus::Unsupported` when the platform (e.g., Windows) or underlying
/// filesystem does not support directory metadata flushing.
pub fn sync_directory(dir: &Path) -> io::Result<SyncStatus> {
    ensure_real_directory(dir, "directory")?;
    platform::sync_directory(dir)
}

fn sync_regular_file_no_symlinks(path: &Path) -> io::Result<SyncStatus> {
    let sym_meta = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&sym_meta) || !sym_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Refusing to sync non-regular file or symlink: {}",
                path.display()
            ),
        ));
    }

    platform::sync_regular_file(path, &sym_meta)
}

fn flush_file_sync_batch(
    batch: &mut Vec<PathBuf>,
    cancel: &AtomicBool,
    report: &mut DurabilityReport,
) -> io::Result<()> {
    if batch.is_empty() {
        return Ok(());
    }

    let statuses: io::Result<Vec<SyncStatus>> = batch
        .par_iter()
        .map(|path| {
            if cancel.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Operation cancelled by user",
                ));
            }
            sync_regular_file_no_symlinks(path)
        })
        .collect();

    batch.clear();
    for status in statuses? {
        report.record_file(status);
    }
    Ok(())
}

/// Recursively syncs all regular files in bounded parallel batches (so filesystems
/// like ext4/jbd2 can group-commit barriers without buffering all file paths in RAM)
/// and syncs all directories bottom-up inside `root` without following symlinks.
///
/// Returns an explicit `DurabilityReport` distinguishing synced, skipped, and
/// platform-unsupported operations.
pub fn sync_tree_no_symlinks(root: &Path, cancel: &AtomicBool) -> io::Result<DurabilityReport> {
    if cancel.load(Ordering::Relaxed) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Operation cancelled by user",
        ));
    }

    ensure_real_directory(root, "staging directory")?;

    let mut report = DurabilityReport::default();
    let mut dirs_to_walk = vec![root.to_path_buf()];
    let mut dirs_to_sync = Vec::new();
    let mut files_batch = Vec::with_capacity(FILE_SYNC_BATCH_SIZE);

    while let Some(current_dir) = dirs_to_walk.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Operation cancelled by user",
            ));
        }

        dirs_to_sync.push(current_dir.clone());

        for entry_res in fs::read_dir(&current_dir)? {
            if cancel.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Operation cancelled by user",
                ));
            }

            let entry = entry_res?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;

            if is_symlink_or_reparse(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Unexpected symlink encountered while syncing restored tree: {}",
                        path.display()
                    ),
                ));
            }

            if meta.is_dir() {
                dirs_to_walk.push(path);
            } else if meta.file_type().is_file() {
                files_batch.push(path);
                if files_batch.len() >= FILE_SYNC_BATCH_SIZE {
                    flush_file_sync_batch(&mut files_batch, cancel, &mut report)?;
                }
            }
        }
    }

    flush_file_sync_batch(&mut files_batch, cancel, &mut report)?;

    // Sync child directories before parent directories so directory entries
    // reach disk bottom-up prior to the final rename.
    for dir in dirs_to_sync.into_iter().rev() {
        if cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Operation cancelled by user",
            ));
        }
        let status = sync_directory(&dir)?;
        report.record_dir(status);
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn sync_tree_and_directory_report_accurate_status_on_nested_files() {
        let temp = tempdir().unwrap();
        let nested = temp.path().join("a").join("b");
        fs::create_dir_all(&nested).unwrap();
        fs::write(temp.path().join("root.txt"), b"root").unwrap();
        fs::write(nested.join("leaf.bin"), b"leaf").unwrap();

        let cancel = AtomicBool::new(false);
        let report = sync_tree_no_symlinks(temp.path(), &cancel).unwrap();
        assert_eq!(report.files_synced, 2);
        assert!(!report.has_errors());

        let dir_status = sync_directory(temp.path()).unwrap();
        #[cfg(windows)]
        {
            assert_eq!(dir_status, SyncStatus::Unsupported);
            assert!(report.dirs_unsupported >= 3);
            assert!(!report.is_fully_synced());
            assert!(report.format_notice("Published").is_some());
        }
        #[cfg(unix)]
        {
            assert!(matches!(
                dir_status,
                SyncStatus::Synced | SyncStatus::Unsupported
            ));
            assert_eq!(report.dirs_synced + report.dirs_unsupported, 3);
        }
    }

    #[test]
    fn durability_report_distinguishes_synced_unsupported_skipped_and_errors() {
        let mut synced = DurabilityReport::default();
        synced.record_file(SyncStatus::Synced);
        synced.record_dir(SyncStatus::Synced);
        assert!(synced.is_fully_synced());
        assert!(!synced.has_errors());
        assert!(synced.format_notice("Published").is_none());

        let mut unsupported = DurabilityReport::default();
        unsupported.record_file(SyncStatus::Synced);
        unsupported.record_dir(SyncStatus::Unsupported);
        assert!(!unsupported.is_fully_synced());
        assert!(!unsupported.has_errors());
        let notice = unsupported.format_notice("Published").unwrap();
        assert!(notice.contains("unsupported"));

        let mut skipped = DurabilityReport::default();
        skipped.record_file(SyncStatus::Skipped);
        assert!(!skipped.is_fully_synced());
        assert!(!skipped.has_errors());
        assert!(skipped
            .format_notice("Published")
            .unwrap()
            .contains("skipped"));

        let mut errored = DurabilityReport::default();
        errored.record_error("disk I/O failed".to_string());
        assert!(errored.has_errors());
        assert!(errored
            .format_notice("Published")
            .unwrap()
            .contains("failed"));
    }

    #[test]
    fn sync_tree_stops_when_cancelled() {
        let temp = tempdir().unwrap();
        fs::write(temp.path().join("file.txt"), b"hello").unwrap();

        let cancel = AtomicBool::new(true);
        let err = sync_tree_no_symlinks(temp.path(), &cancel).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }

    #[cfg(unix)]
    #[test]
    fn sync_tree_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let temp = tempdir().unwrap();
        let outside = temp.path().join("outside.txt");
        let staged = temp.path().join("staged");
        fs::create_dir_all(&staged).unwrap();
        fs::write(&outside, b"outside").unwrap();
        symlink(&outside, staged.join("bad_link")).unwrap();

        let cancel = AtomicBool::new(false);
        let err = sync_tree_no_symlinks(&staged, &cancel).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
