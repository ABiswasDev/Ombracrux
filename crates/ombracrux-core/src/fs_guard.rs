use rand::RngCore;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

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
