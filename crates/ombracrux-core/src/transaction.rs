use crate::fs_guard::{path_entry_exists, sync_directory, DurabilityReport};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use tempfile::{Builder as TempFileBuilder, NamedTempFile};

/// Holds hidden temporary `.partial` files until all encrypted shares finish
/// cleanly, publishing each share without overwriting existing outputs and
/// rolling back earlier shares if a later publication fails.
#[derive(Default)]
pub struct ShareOutputTransaction {
    partial_files: Vec<Option<NamedTempFile>>,
    final_paths: Vec<PathBuf>,
    published_paths: Vec<PathBuf>,
    committed: bool,
}

impl ShareOutputTransaction {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create_partial(&mut self, output_dir: &Path, final_path: PathBuf) -> io::Result<File> {
        if path_entry_exists(&final_path).map_err(|error| {
            io::Error::new(error.kind(), format!("Cannot inspect destination: {error}"))
        })? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "Refusing to overwrite existing output: {}",
                    final_path.display()
                ),
            ));
        }

        if self.final_paths.iter().any(|path| path == &final_path) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Duplicate output path: {}", final_path.display()),
            ));
        }

        let temporary = TempFileBuilder::new()
            .prefix(".ombracrux-")
            .suffix(".partial")
            .tempfile_in(output_dir)
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("Cannot create temporary share file: {error}"),
                )
            })?;

        let writer = temporary.reopen().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("Cannot open temporary share for writing: {error}"),
            )
        })?;

        self.partial_files.push(Some(temporary));
        self.final_paths.push(final_path);

        Ok(writer)
    }

    fn rollback_published(&mut self) -> Vec<String> {
        let paths = std::mem::take(&mut self.published_paths);
        let mut failed_paths = Vec::new();
        let mut errors = Vec::new();

        for path in paths.into_iter().rev() {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    errors.push(format!("{}: {}", path.display(), error));
                    failed_paths.push(path);
                }
            }
        }

        self.published_paths = failed_paths;
        errors
    }

    /// Publishes each share atomically without overwriting existing outputs.
    /// If a handled commit failure occurs, previously published shares are
    /// rolled back where possible. Multi-share publication is not a single
    /// atomic filesystem transaction.
    ///
    /// Returns a `DurabilityReport` describing post-publish parent directory
    /// synchronization outcomes without treating publication as failed.
    pub fn commit(&mut self) -> io::Result<DurabilityReport> {
        for final_path in &self.final_paths {
            if path_entry_exists(final_path).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "Cannot inspect destination {}: {error}",
                        final_path.display()
                    ),
                )
            })? {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "Refusing to overwrite existing output: {}",
                        final_path.display()
                    ),
                ));
            }
        }

        for index in 0..self.partial_files.len() {
            let temporary = self.partial_files[index].take().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "Missing temporary share file")
            })?;

            let final_path = self.final_paths[index].clone();

            match temporary.persist_noclobber(&final_path) {
                Ok(file) => {
                    drop(file);
                    self.published_paths.push(final_path);
                }
                Err(error) => {
                    let kind = error.error.kind();
                    let reason = error.error.to_string();
                    drop(error);

                    let rollback_errors = self.rollback_published();

                    if rollback_errors.is_empty() {
                        return Err(io::Error::new(
                            kind,
                            format!(
                                "Could not publish {}: {}. Earlier published shares were rolled back.",
                                final_path.display(),
                                reason
                            ),
                        ));
                    }

                    return Err(io::Error::new(
                        kind,
                        format!(
                            "Could not publish {}: {}. Rollback also failed for: {}",
                            final_path.display(),
                            reason,
                            rollback_errors.join("; ")
                        ),
                    ));
                }
            }
        }

        // All shares are published; mark committed before directory fsync so
        // `Drop` can never roll back already-published shares.
        self.committed = true;

        let mut durability = DurabilityReport::default();
        let mut synced_parents = HashSet::new();
        for published in &self.published_paths {
            if let Some(parent) = published.parent() {
                if synced_parents.insert(parent.to_path_buf()) {
                    match sync_directory(parent) {
                        Ok(status) => durability.record_dir(status),
                        Err(error) => {
                            durability.record_error(format!("{}: {error}", parent.display()));
                        }
                    }
                }
            }
        }

        Ok(durability)
    }
}

impl Drop for ShareOutputTransaction {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.rollback_published();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hygiene::{clean_hygiene_dir, DirectoryHygieneLock, HYGIENE_LOCK_FILE_NAME};
    use std::io::Write;
    use tempfile::tempdir;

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

    #[test]
    fn transaction_removes_partial_files_on_drop() {
        let temp = tempdir().unwrap();
        let output = temp.path();

        let final_path = output.join("test.part1.ombracrx");

        let mut transaction = ShareOutputTransaction::new();
        let mut file = transaction.create_partial(output, final_path).unwrap();

        file.write_all(b"partial encrypted share").unwrap();
        drop(file);

        assert_eq!(non_lock_entry_count(output), 1);

        drop(transaction);

        assert_eq!(non_lock_entry_count(output), 0);
    }

    #[test]
    fn active_split_transaction_protected_from_hygiene_by_shared_lock() {
        let temp = tempdir().unwrap();
        let output = temp.path();

        let final_path = output.join("locked.part1.ombracrx");
        let hygiene_lock = DirectoryHygieneLock::acquire_shared(output).unwrap();

        let mut transaction = ShareOutputTransaction::new();
        let mut file = transaction
            .create_partial(output, final_path.clone())
            .unwrap();
        file.write_all(b"live encrypted share bytes").unwrap();
        drop(file);

        let clean_during_split = clean_hygiene_dir(output).unwrap();
        assert!(clean_during_split.active_operation);
        assert_eq!(clean_during_split.removed_count, 0);
        assert_eq!(non_lock_entry_count(output), 1);

        let commit_durability = transaction.commit().unwrap();
        assert!(!commit_durability.has_errors());
        #[cfg(windows)]
        assert!(commit_durability.dirs_unsupported > 0);
        drop(hygiene_lock);

        assert!(final_path.exists());
        let clean_after_split = clean_hygiene_dir(output).unwrap();
        assert!(!clean_after_split.active_operation);
        assert_eq!(clean_after_split.removed_count, 0);
        assert!(final_path.exists());
    }

    #[test]
    fn transaction_does_not_overwrite_an_existing_output() {
        let temp = tempdir().unwrap();
        let output = temp.path();

        let final_path = output.join("existing.part1.ombracrx");
        fs::write(&final_path, b"keep this file").unwrap();

        let mut transaction = ShareOutputTransaction::new();

        assert!(transaction
            .create_partial(output, final_path.clone())
            .is_err());

        drop(transaction);

        assert_eq!(fs::read(&final_path).unwrap(), b"keep this file");
        assert_eq!(non_lock_entry_count(output), 1);
    }

    #[test]
    fn transaction_rolls_back_if_a_destination_appears_before_commit() {
        let temp = tempdir().unwrap();
        let output = temp.path();

        let final_one = output.join("vault.part1.ombracrx");
        let final_two = output.join("vault.part2.ombracrx");

        let mut transaction = ShareOutputTransaction::new();

        let mut file_one = transaction
            .create_partial(output, final_one.clone())
            .unwrap();
        file_one.write_all(b"first share").unwrap();
        drop(file_one);

        let mut file_two = transaction
            .create_partial(output, final_two.clone())
            .unwrap();
        file_two.write_all(b"second share").unwrap();
        drop(file_two);

        fs::write(&final_two, b"external file").unwrap();

        assert!(transaction.commit().is_err());
        drop(transaction);

        assert!(!final_one.exists());
        assert_eq!(fs::read(&final_two).unwrap(), b"external file");
    }

    #[test]
    fn commit_rolls_back_first_share_when_later_publication_fails() {
        let temp = tempdir().unwrap();
        let output = temp.path();

        let final_one = output.join("vault.part1.ombracrx");
        let final_two = output.join("missing_parent").join("vault.part2.ombracrx");

        let mut transaction = ShareOutputTransaction::new();

        let mut file_one = transaction
            .create_partial(output, final_one.clone())
            .unwrap();
        file_one.write_all(b"first share").unwrap();
        drop(file_one);

        let mut file_two = transaction
            .create_partial(output, final_two.clone())
            .unwrap();
        file_two.write_all(b"second share").unwrap();
        drop(file_two);

        let error = transaction.commit().unwrap_err();

        assert!(
            error
                .to_string()
                .contains("Earlier published shares were rolled back"),
            "Unexpected error: {error}"
        );

        assert!(!final_one.exists());
        assert!(!final_two.exists());
        assert_eq!(non_lock_entry_count(output), 0);
    }
}
