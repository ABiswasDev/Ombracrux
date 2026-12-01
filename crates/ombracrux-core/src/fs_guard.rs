use rand::RngCore;
use rayon::prelude::*;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

const FILE_SYNC_BATCH_SIZE: usize = 256;

#[cfg(unix)]
const fn libc_o_nofollow() -> i32 {
    #[cfg(target_os = "linux")]
    {
        0o400000
    }
    #[cfg(target_os = "macos")]
    {
        0x0100
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn MoveFileExW(
        lp_existing_file_name: *const u16,
        lp_new_file_name: *const u16,
        dw_flags: u32,
    ) -> i32;
}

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

/// Indicates whether no-clobber publication used a kernel-atomic primitive or
/// fell back to a rechecked rename on a filesystem lacking atomic no-replace flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishMethod {
    AtomicNoClobber,
    CheckedRenameFallback,
}

/// Stable handle-backed file identity used to detect concurrent replacement
/// of a source file between open and post-read verification.
#[derive(Debug)]
pub struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(windows)]
    handle: Option<same_file::Handle>,
    #[cfg(windows)]
    creation_time: u64,
    #[cfg(windows)]
    last_write_time: u64,
    #[cfg(windows)]
    file_size: u64,
    #[cfg(not(any(unix, windows)))]
    file_size: u64,
}

/// Captures a stable identity snapshot from an already-opened regular file handle.
///
/// On Unix, records `(dev, ino)`. On Windows, captures a `same_file::Handle`
/// (`GetFileInformationByHandle` volume serial + 64-bit file index) when supported
/// by the underlying filesystem alongside timestamp/size metadata as a fallback.
pub fn capture_file_identity(file: &File) -> io::Result<FileIdentity> {
    let meta = file.metadata()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let handle = file.try_clone().and_then(same_file::Handle::from_file).ok();
        Ok(FileIdentity {
            handle,
            creation_time: meta.creation_time(),
            last_write_time: meta.last_write_time(),
            file_size: meta.file_size(),
        })
    }

    #[cfg(not(any(unix, windows)))]
    {
        Ok(FileIdentity {
            file_size: meta.len(),
        })
    }
}

/// Verifies that `path` still refers to the same underlying regular file captured
/// in `expected`, rejecting symlinks/reparse points and atomic replacements.
pub fn verify_path_matches_file_identity(path: &Path, expected: &FileIdentity) -> io::Result<()> {
    let post_path_meta = fs::symlink_metadata(path).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Source file disappeared or could not be re-verified after archiving ({error}): {}",
                path.display()
            ),
        )
    })?;

    if is_symlink_or_reparse(&post_path_meta) || !post_path_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Detected concurrent file replacement during archiving: {}",
                path.display()
            ),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if post_path_meta.dev() != expected.dev || post_path_meta.ino() != expected.ino {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Detected concurrent file replacement during archiving: {}",
                    path.display()
                ),
            ));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

        if post_path_meta.creation_time() != expected.creation_time
            || post_path_meta.last_write_time() != expected.last_write_time
            || post_path_meta.file_size() != expected.file_size
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Detected concurrent file replacement during archiving: {}",
                    path.display()
                ),
            ));
        }

        if let Some(ref pre_handle) = expected.handle {
            let reopened = fs::OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
                .map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "Source file could not be re-verified after archiving ({error}): {}",
                            path.display()
                        ),
                    )
                })?;

            let reopen_meta = reopened.metadata()?;
            if is_symlink_or_reparse(&reopen_meta) || !reopen_meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Detected concurrent file replacement during archiving: {}",
                        path.display()
                    ),
                ));
            }

            if let Ok(post_handle) = same_file::Handle::from_file(reopened) {
                if &post_handle != pre_handle {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "Detected concurrent file replacement during archiving: {}",
                            path.display()
                        ),
                    ));
                }
            }
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        if post_path_meta.len() != expected.file_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Detected concurrent file replacement during archiving: {}",
                    path.display()
                ),
            ));
        }
    }

    Ok(())
}

/// Returns true if `meta` represents a symbolic link or (on Windows) any NTFS
/// reparse point such as a directory junction or mount point.
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }

    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Checks whether a filesystem entry exists without following symlinks, so
/// broken symlinks still count as existing paths.
pub fn path_entry_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(not(windows))]
fn checked_rename_fallback(src: &Path, dst: &Path) -> io::Result<PublishMethod> {
    if path_entry_exists(dst)? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "Refusing to overwrite existing destination: {}",
                dst.display()
            ),
        ));
    }

    fs::rename(src, dst)?;
    Ok(PublishMethod::CheckedRenameFallback)
}

#[cfg(windows)]
fn to_wide_null(path: &Path) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Path contains an interior NUL byte",
        ));
    }
    wide.push(0);
    Ok(wide)
}

/// Publishes `src` (file or directory) to `dst` without overwriting an existing
/// destination. Uses kernel-atomic no-replace primitives where supported
/// (`renameat2(RENAME_NOREPLACE)` on Linux, `renameatx_np(RENAME_EXCL)` via
/// `RenameFlags::NOREPLACE` on macOS, `MoveFileExW(..., 0)` on Windows) and falls
/// back to a rechecked rename only when the filesystem reports the atomic flag is
/// unsupported (e.g., FAT32/exFAT/FUSE).
pub fn publish_noclobber(src: &Path, dst: &Path) -> io::Result<PublishMethod> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use rustix::fs::{renameat_with, RenameFlags, CWD};
        use rustix::io::Errno;

        match renameat_with(CWD, src, CWD, dst, RenameFlags::NOREPLACE) {
            Ok(()) => Ok(PublishMethod::AtomicNoClobber),
            Err(err) if err == Errno::EXIST => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "Refusing to overwrite existing destination: {}",
                    dst.display()
                ),
            )),
            Err(err)
                if err == Errno::NOSYS
                    || err == Errno::INVAL
                    || err == Errno::NOTSUP
                    || err == Errno::OPNOTSUPP =>
            {
                checked_rename_fallback(src, dst)
            }
            Err(err) => Err(io::Error::from(err)),
        }
    }

    #[cfg(windows)]
    {
        let src_wide = to_wide_null(src)?;
        let dst_wide = to_wide_null(dst)?;
        // SAFETY: `src_wide` and `dst_wide` are valid NUL-terminated UTF-16
        // buffers that remain live for the duration of the synchronous Win32 call.
        // Passing `dwFlags = 0` (omitting `MOVEFILE_REPLACE_EXISTING`) atomically
        // refuses to overwrite an existing destination file or directory.
        let ok = unsafe { MoveFileExW(src_wide.as_ptr(), dst_wide.as_ptr(), 0) };
        if ok != 0 {
            return Ok(PublishMethod::AtomicNoClobber);
        }

        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::AlreadyExists
            || matches!(err.raw_os_error(), Some(80) | Some(183))
            || (err.kind() == io::ErrorKind::PermissionDenied
                && path_entry_exists(dst).unwrap_or(false))
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "Refusing to overwrite existing destination: {}",
                    dst.display()
                ),
            ));
        }
        Err(err)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        checked_rename_fallback(src, dst)
    }
}

/// Rejects symlinks/reparse points and non-directories for a given directory path.
pub fn ensure_real_directory(path: &Path, label: &str) -> io::Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|error| {
        io::Error::new(error.kind(), format!("Cannot inspect {label}: {error}"))
    })?;

    if is_symlink_or_reparse(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Symlinks are not currently supported as the {label}: {}",
                path.display()
            ),
        ));
    }

    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("The {label} must be an existing directory"),
        ));
    }

    Ok(())
}

/// Flushes directory metadata to durable storage on Unix so newly created or
/// renamed entries survive sudden power loss.
///
/// Explicitly returns `SyncStatus::Synced` when `fsync` succeeds and
/// `SyncStatus::Unsupported` when the platform (e.g., Windows) or underlying
/// filesystem does not support directory metadata flushing.
pub fn sync_directory(dir: &Path) -> io::Result<SyncStatus> {
    ensure_real_directory(dir, "directory")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let dir_handle = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc_o_nofollow())
            .open(dir)?;

        let handle_meta = dir_handle.metadata()?;
        if is_symlink_or_reparse(&handle_meta) || !handle_meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Target changed from a directory before sync: {}",
                    dir.display()
                ),
            ));
        }

        match dir_handle.sync_all() {
            Ok(()) => Ok(SyncStatus::Synced),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                ) =>
            {
                Ok(SyncStatus::Unsupported)
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(not(unix))]
    {
        Ok(SyncStatus::Unsupported)
    }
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

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc_o_nofollow())
            .open(path)?;
        let open_meta = file.metadata()?;
        if is_symlink_or_reparse(&open_meta) || !open_meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Entry changed from regular file before sync: {}",
                    path.display()
                ),
            ));
        }
        match file.sync_all() {
            Ok(()) => Ok(SyncStatus::Synced),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                ) =>
            {
                Ok(SyncStatus::Unsupported)
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        match fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(file) => {
                let open_meta = file.metadata()?;
                if is_symlink_or_reparse(&open_meta) || !open_meta.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "Entry changed from regular file before sync: {}",
                            path.display()
                        ),
                    ));
                }
                match file.sync_all() {
                    Ok(()) => Ok(SyncStatus::Synced),
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                        ) =>
                    {
                        Ok(SyncStatus::Unsupported)
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error)
                if error.kind() == io::ErrorKind::PermissionDenied
                    && sym_meta.permissions().readonly() =>
            {
                // FlushFileBuffers requires write access on Windows; read-only
                // extracted files cannot be reopened for write without altering ACLs.
                Ok(SyncStatus::Skipped)
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let file = File::open(path)?;
        file.sync_all()?;
        Ok(SyncStatus::Synced)
    }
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

/// Opens or creates a directory coordination lock file without following
/// symlinks or NTFS reparse points, verifying that the opened handle is a
/// regular file. Never truncates or unlinks existing lock files.
pub fn open_verified_lock_file(path: &Path) -> io::Result<File> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Symlinks are not allowed for the coordination lock file: {}",
                        path.display()
                    ),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Coordination lock path is not a regular file: {}",
                        path.display()
                    ),
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc_o_nofollow())
            .open(path)?
    };

    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?
    };

    #[cfg(not(any(unix, windows)))]
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(path)?;

    let open_meta = file.metadata()?;
    if is_symlink_or_reparse(&open_meta) || !open_meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Coordination lock file resolved to a non-regular entry: {}",
                path.display()
            ),
        ));
    }

    Ok(file)
}

/// Opens an existing coordination lock file without creating it and without
/// following symlinks or NTFS reparse points. Returns `Ok(None)` if absent.
pub fn try_open_existing_verified_lock_file(path: &Path) -> io::Result<Option<File>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Symlinks are not allowed for the coordination lock file: {}",
                        path.display()
                    ),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Coordination lock path is not a regular file: {}",
                        path.display()
                    ),
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }

    #[cfg(unix)]
    let open_result = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc_o_nofollow())
            .open(path)
    };

    #[cfg(windows)]
    let open_result = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    };

    #[cfg(not(any(unix, windows)))]
    let open_result = fs::OpenOptions::new().read(true).write(true).open(path);

    let file = match open_result {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };

    let open_meta = file.metadata()?;
    if is_symlink_or_reparse(&open_meta) || !open_meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Coordination lock file resolved to a non-regular entry: {}",
                path.display()
            ),
        ));
    }

    Ok(Some(file))
}

/// Opens a regular file without following symlinks/reparse points and verifies
/// the opened descriptor against pre-open metadata to catch concurrent TOCTOU swaps.
pub fn open_verified_regular_file(path: &Path) -> io::Result<File> {
    let sym_meta = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&sym_meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Symlinks are not currently supported in source directories: {}",
                path.display()
            ),
        ));
    }
    if !sym_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Unsupported filesystem entry in source directory: {}",
                path.display()
            ),
        ));
    }

    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc_o_nofollow())
            .open(path)?
    };

    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?
    };

    #[cfg(not(any(unix, windows)))]
    let file = File::open(path)?;

    let open_meta = file.metadata()?;

    if is_symlink_or_reparse(&open_meta) || !open_meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Source entry changed to a non-regular file during archiving: {}",
                path.display()
            ),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if sym_meta.dev() != open_meta.dev() || sym_meta.ino() != open_meta.ino() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Detected concurrent file replacement during archiving: {}",
                    path.display()
                ),
            ));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if sym_meta.creation_time() != open_meta.creation_time()
            || sym_meta.last_write_time() != open_meta.last_write_time()
            || sym_meta.file_size() != open_meta.file_size()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Detected concurrent file or reparse-point replacement during archiving: {}",
                    path.display()
                ),
            ));
        }
    }

    Ok(file)
}

/// Reads and sorts directory entries while verifying that the directory itself
/// was not swapped with a symlink or different inode during traversal.
pub fn read_verified_directory_entries(current_dir: &Path) -> io::Result<Vec<fs::DirEntry>> {
    let pre_meta = fs::symlink_metadata(current_dir)?;
    if is_symlink_or_reparse(&pre_meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Symlinks are not currently supported in source directories: {}",
                current_dir.display()
            ),
        ));
    }
    if !pre_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Expected a directory in source tree: {}",
                current_dir.display()
            ),
        ));
    }

    #[cfg(unix)]
    let dir_handle = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc_o_nofollow())
            .open(current_dir)?
    };

    #[cfg(windows)]
    let dir_handle = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(current_dir)?
    };

    let mut entries: Vec<fs::DirEntry> =
        fs::read_dir(current_dir)?.collect::<io::Result<Vec<_>>>()?;

    let post_meta = fs::symlink_metadata(current_dir)?;
    if is_symlink_or_reparse(&post_meta) || !post_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Detected concurrent directory replacement during archiving: {}",
                current_dir.display()
            ),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let handle_meta = dir_handle.metadata()?;
        if !handle_meta.is_dir()
            || pre_meta.dev() != handle_meta.dev()
            || pre_meta.ino() != handle_meta.ino()
            || post_meta.dev() != handle_meta.dev()
            || post_meta.ino() != handle_meta.ino()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Detected concurrent directory inode change during archiving: {}",
                    current_dir.display()
                ),
            ));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let handle_meta = dir_handle.metadata()?;
        if is_symlink_or_reparse(&handle_meta)
            || !handle_meta.is_dir()
            || pre_meta.creation_time() != handle_meta.creation_time()
            || post_meta.creation_time() != handle_meta.creation_time()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Detected concurrent directory or reparse-point change during archiving: {}",
                    current_dir.display()
                ),
            ));
        }
    }

    entries.sort_by_key(|entry| entry.file_name());
    Ok(entries)
}

/// Recursively deletes a directory without ever traversing symlinks or reparse points.
pub fn remove_dir_no_symlinks(dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Refusing to traverse non-directory or symlink during cleanup",
        ));
    }

    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let entry_meta = fs::symlink_metadata(&path)?;
        if is_symlink_or_reparse(&entry_meta) || entry_meta.file_type().is_file() {
            fs::remove_file(&path)?;
        } else if entry_meta.is_dir() {
            remove_dir_no_symlinks(&path)?;
        } else {
            let _ = fs::remove_file(&path);
        }
    }

    fs::remove_dir(dir)
}

/// Creates a unique private staging directory (`0o700` on Unix) inside `output_root`
/// along with its matching final published directory path.
pub fn create_private_staging_dir(output_root: &Path) -> io::Result<(PathBuf, PathBuf)> {
    let mut rng = rand::thread_rng();

    for _ in 0..32 {
        let mut random_bytes = [0u8; 16];
        rng.fill_bytes(&mut random_bytes);

        let suffix = random_bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join("");

        let staging_path = output_root.join(format!(".ombracrx-restore-{suffix}.tmp"));
        let final_path = output_root.join(format!("Ombracrux-Restored-{suffix}"));

        if path_entry_exists(&final_path)? {
            continue;
        }
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = fs::DirBuilder::new();

        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }

        match builder.create(&staging_path) {
            Ok(()) => return Ok((staging_path, final_path)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                continue;
            }
            Err(error) => return Err(error),
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "Could not create a unique restoration staging directory",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;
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
    fn publish_noclobber_moves_entries_and_refuses_existing_file_or_empty_dir() {
        let temp = tempdir().unwrap();

        // 1. Publishing a file into a fresh destination succeeds.
        let src_file = temp.path().join("src.partial");
        let dst_file = temp.path().join("final.txt");
        fs::write(&src_file, b"new file").unwrap();
        publish_noclobber(&src_file, &dst_file).unwrap();
        assert!(!src_file.exists());
        assert_eq!(fs::read(&dst_file).unwrap(), b"new file");

        // 2. Publishing over an existing file must fail with AlreadyExists.
        let src_file_2 = temp.path().join("src2.partial");
        fs::write(&src_file_2, b"overwrite attempt").unwrap();
        let err = publish_noclobber(&src_file_2, &dst_file).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(src_file_2.exists());
        assert_eq!(fs::read(&dst_file).unwrap(), b"new file");

        // 3. Publishing a directory into a fresh destination succeeds.
        let src_dir = temp.path().join(".staging.tmp");
        let dst_dir = temp.path().join("restored_ok");
        fs::create_dir(&src_dir).unwrap();
        fs::write(src_dir.join("inside.txt"), b"ok").unwrap();
        publish_noclobber(&src_dir, &dst_dir).unwrap();
        assert!(!src_dir.exists());
        assert_eq!(fs::read(dst_dir.join("inside.txt")).unwrap(), b"ok");

        // 4. Publishing a directory onto an existing EMPTY directory must fail
        //    with AlreadyExists (unlike plain Unix `rename()`).
        let src_dir_2 = temp.path().join(".staging2.tmp");
        let existing_empty_dir = temp.path().join("existing_empty");
        fs::create_dir(&src_dir_2).unwrap();
        fs::write(src_dir_2.join("inside.txt"), b"should not replace").unwrap();
        fs::create_dir(&existing_empty_dir).unwrap();

        let dir_err = publish_noclobber(&src_dir_2, &existing_empty_dir).unwrap_err();
        assert_eq!(dir_err.kind(), io::ErrorKind::AlreadyExists);
        assert!(src_dir_2.exists());
        assert!(!existing_empty_dir.join("inside.txt").exists());
    }

    #[test]
    fn file_identity_distinguishes_two_files_with_identical_size_and_timestamps() {
        let temp = tempdir().unwrap();
        let file_a_path = temp.path().join("a.bin");
        let file_b_path = temp.path().join("b.bin");

        fs::write(&file_a_path, b"identical bytes").unwrap();
        fs::write(&file_b_path, b"identical bytes").unwrap();

        let shared_time = SystemTime::now();
        File::options()
            .write(true)
            .open(&file_a_path)
            .unwrap()
            .set_modified(shared_time)
            .unwrap();
        File::options()
            .write(true)
            .open(&file_b_path)
            .unwrap()
            .set_modified(shared_time)
            .unwrap();

        let open_a = open_verified_regular_file(&file_a_path).unwrap();
        let id_a = capture_file_identity(&open_a).unwrap();

        verify_path_matches_file_identity(&file_a_path, &id_a).unwrap();
        let err = verify_path_matches_file_identity(&file_b_path, &id_a).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err
            .to_string()
            .contains("Detected concurrent file replacement during archiving"));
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
