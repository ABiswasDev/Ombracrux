mod durability;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use unix as platform;
#[cfg(windows)]
use windows as platform;

pub use durability::{sync_directory, sync_tree_no_symlinks, DurabilityReport, SyncStatus};

use rand::RngCore;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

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
    inner: platform::PlatformFileIdentity,
}

/// Captures a stable identity snapshot from an already-opened regular file handle.
///
/// On Unix, records `(dev, ino)`. On Windows, captures a `same_file::Handle`
/// (`GetFileInformationByHandle` volume serial + 64-bit file index) when supported
/// by the underlying filesystem alongside timestamp/size metadata as a fallback.
pub fn capture_file_identity(file: &File) -> io::Result<FileIdentity> {
    let meta = file.metadata()?;
    Ok(FileIdentity {
        inner: platform::capture_platform_identity(file, &meta)?,
    })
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

    platform::verify_platform_identity(path, &post_path_meta, &expected.inner)
}

/// Returns true if `meta` represents a symbolic link or (on Windows) any NTFS
/// reparse point such as a directory junction or mount point.
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    platform::is_symlink_or_reparse(meta)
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
pub(super) fn checked_rename_fallback(src: &Path, dst: &Path) -> io::Result<PublishMethod> {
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

/// Publishes `src` (file or directory) to `dst` without overwriting an existing
/// destination. Uses kernel-atomic no-replace primitives where supported
/// (`renameat2(RENAME_NOREPLACE)` on Linux, `renameatx_np(RENAME_EXCL)` via
/// `RenameFlags::NOREPLACE` on macOS, `MoveFileExW(..., 0)` on Windows) and falls
/// back to a rechecked rename only when the filesystem reports the atomic flag is
/// unsupported (e.g., FAT32/exFAT/FUSE).
pub fn publish_noclobber(src: &Path, dst: &Path) -> io::Result<PublishMethod> {
    platform::publish_noclobber(src, dst)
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

    let file = platform::open_lock_file_create(path)?;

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

    let file = match platform::open_lock_file_existing(path) {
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

    let file = platform::open_regular_file_nofollow(path)?;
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

    platform::verify_opened_regular_file(path, &sym_meta, &open_meta)?;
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

    let dir_handle = platform::open_dir_nofollow(current_dir)?;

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

    platform::verify_directory_handle(current_dir, &pre_meta, &dir_handle, &post_meta)?;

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

        let mut builder = fs::DirBuilder::new();
        platform::configure_private_dir_builder(&mut builder);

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

#[cfg(not(any(unix, windows)))]
mod platform {
    use super::{checked_rename_fallback, PublishMethod, SyncStatus};
    use std::fs::{self, File};
    use std::io;
    use std::path::Path;

    pub(super) type PlatformDirHandle = ();

    #[derive(Debug)]
    pub(super) struct PlatformFileIdentity {
        file_size: u64,
    }

    pub(super) fn capture_platform_identity(
        _file: &File,
        meta: &fs::Metadata,
    ) -> io::Result<PlatformFileIdentity> {
        Ok(PlatformFileIdentity {
            file_size: meta.len(),
        })
    }

    pub(super) fn verify_platform_identity(
        path: &Path,
        post_path_meta: &fs::Metadata,
        expected: &PlatformFileIdentity,
    ) -> io::Result<()> {
        if post_path_meta.len() != expected.file_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Detected concurrent file replacement during archiving: {}",
                    path.display()
                ),
            ));
        }
        Ok(())
    }

    pub(super) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
        meta.file_type().is_symlink()
    }

    pub(super) fn publish_noclobber(src: &Path, dst: &Path) -> io::Result<PublishMethod> {
        checked_rename_fallback(src, dst)
    }

    pub(super) fn sync_directory(_dir: &Path) -> io::Result<SyncStatus> {
        Ok(SyncStatus::Unsupported)
    }

    pub(super) fn sync_regular_file(
        path: &Path,
        _sym_meta: &fs::Metadata,
    ) -> io::Result<SyncStatus> {
        let file = File::open(path)?;
        file.sync_all()?;
        Ok(SyncStatus::Synced)
    }

    pub(super) fn open_lock_file_create(path: &Path) -> io::Result<File> {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(path)
    }

    pub(super) fn open_lock_file_existing(path: &Path) -> io::Result<File> {
        fs::OpenOptions::new().read(true).write(true).open(path)
    }

    pub(super) fn open_regular_file_nofollow(path: &Path) -> io::Result<File> {
        File::open(path)
    }

    pub(super) fn verify_opened_regular_file(
        _path: &Path,
        _sym_meta: &fs::Metadata,
        _open_meta: &fs::Metadata,
    ) -> io::Result<()> {
        Ok(())
    }

    pub(super) fn open_dir_nofollow(_dir: &Path) -> io::Result<PlatformDirHandle> {
        Ok(())
    }

    pub(super) fn verify_directory_handle(
        _current_dir: &Path,
        _pre_meta: &fs::Metadata,
        _dir_handle: &PlatformDirHandle,
        _post_meta: &fs::Metadata,
    ) -> io::Result<()> {
        Ok(())
    }

    pub(super) fn configure_private_dir_builder(_builder: &mut fs::DirBuilder) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;
    use tempfile::tempdir;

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
}
