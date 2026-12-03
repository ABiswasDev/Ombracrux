use super::{path_entry_exists, PublishMethod, SyncStatus};
use std::fs::{self, File};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::thread;
use std::time::Duration;

pub(super) type PlatformDirHandle = File;

const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SHARING_VIOLATION: i32 = 32;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn MoveFileExW(
        lp_existing_file_name: *const u16,
        lp_new_file_name: *const u16,
        dw_flags: u32,
    ) -> i32;
}

#[derive(Debug)]
pub(super) struct PlatformFileIdentity {
    handle: Option<same_file::Handle>,
    creation_time: u64,
    last_write_time: u64,
    file_size: u64,
}

fn to_wide_null(path: &Path) -> io::Result<Vec<u16>> {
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

fn is_transient_lock_cleanup_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(ERROR_SHARING_VIOLATION) | Some(ERROR_ACCESS_DENIED)
    )
}

pub(super) fn capture_platform_identity(
    file: &File,
    meta: &fs::Metadata,
) -> io::Result<PlatformFileIdentity> {
    let handle = file.try_clone().and_then(same_file::Handle::from_file).ok();
    Ok(PlatformFileIdentity {
        handle,
        creation_time: meta.creation_time(),
        last_write_time: meta.last_write_time(),
        file_size: meta.file_size(),
    })
}

pub(super) fn verify_platform_identity(
    path: &Path,
    post_path_meta: &fs::Metadata,
    expected: &PlatformFileIdentity,
) -> io::Result<()> {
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

    Ok(())
}

pub(super) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

pub(super) fn publish_noclobber(src: &Path, dst: &Path) -> io::Result<PublishMethod> {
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

pub(super) fn sync_directory(_dir: &Path) -> io::Result<SyncStatus> {
    Ok(SyncStatus::Unsupported)
}

pub(super) fn sync_regular_file(path: &Path, sym_meta: &fs::Metadata) -> io::Result<SyncStatus> {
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

pub(super) fn open_lock_file_create(path: &Path) -> io::Result<File> {
    let mut attempt = 0;
    loop {
        match fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .attributes(FILE_ATTRIBUTE_HIDDEN)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(file) => return Ok(file),
            Err(error) if is_transient_lock_cleanup_error(&error) && attempt < 8 => {
                attempt += 1;
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(error),
        }
    }
}

pub(super) fn open_lock_file_existing(path: &Path) -> io::Result<File> {
    let mut attempt = 0;
    loop {
        match fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(file) => return Ok(file),
            Err(error) if is_transient_lock_cleanup_error(&error) && attempt < 8 => {
                attempt += 1;
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(error),
        }
    }
}

pub(super) fn open_regular_file_nofollow(path: &Path) -> io::Result<File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

pub(super) fn verify_opened_regular_file(
    path: &Path,
    sym_meta: &fs::Metadata,
    open_meta: &fs::Metadata,
) -> io::Result<()> {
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
    Ok(())
}

pub(super) fn open_dir_nofollow(dir: &Path) -> io::Result<PlatformDirHandle> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)
}

pub(super) fn verify_directory_handle(
    current_dir: &Path,
    pre_meta: &fs::Metadata,
    dir_handle: &PlatformDirHandle,
    post_meta: &fs::Metadata,
) -> io::Result<()> {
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
    Ok(())
}

pub(super) fn configure_private_dir_builder(_builder: &mut fs::DirBuilder) {}
