use super::{checked_rename_fallback, PublishMethod, SyncStatus};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

pub(super) type PlatformDirHandle = File;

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

#[derive(Debug)]
pub(super) struct PlatformFileIdentity {
    dev: u64,
    ino: u64,
}

pub(super) fn capture_platform_identity(
    _file: &File,
    meta: &fs::Metadata,
) -> io::Result<PlatformFileIdentity> {
    Ok(PlatformFileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

pub(super) fn verify_platform_identity(
    path: &Path,
    post_path_meta: &fs::Metadata,
    expected: &PlatformFileIdentity,
) -> io::Result<()> {
    if post_path_meta.dev() != expected.dev || post_path_meta.ino() != expected.ino {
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

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        checked_rename_fallback(src, dst)
    }
}

pub(super) fn sync_directory(dir: &Path) -> io::Result<SyncStatus> {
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

pub(super) fn sync_regular_file(path: &Path, _sym_meta: &fs::Metadata) -> io::Result<SyncStatus> {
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

pub(super) fn open_lock_file_create(path: &Path) -> io::Result<File> {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc_o_nofollow())
        .open(path)
}

pub(super) fn open_lock_file_existing(path: &Path) -> io::Result<File> {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc_o_nofollow())
        .open(path)
}

pub(super) fn open_regular_file_nofollow(path: &Path) -> io::Result<File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc_o_nofollow())
        .open(path)
}

pub(super) fn verify_opened_regular_file(
    path: &Path,
    sym_meta: &fs::Metadata,
    open_meta: &fs::Metadata,
) -> io::Result<()> {
    if sym_meta.dev() != open_meta.dev() || sym_meta.ino() != open_meta.ino() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Detected concurrent file replacement during archiving: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

pub(super) fn open_dir_nofollow(dir: &Path) -> io::Result<PlatformDirHandle> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc_o_nofollow())
        .open(dir)
}

pub(super) fn verify_directory_handle(
    current_dir: &Path,
    pre_meta: &fs::Metadata,
    dir_handle: &PlatformDirHandle,
    post_meta: &fs::Metadata,
) -> io::Result<()> {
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
    Ok(())
}

pub(super) fn configure_private_dir_builder(builder: &mut fs::DirBuilder) {
    builder.mode(0o700);
}
