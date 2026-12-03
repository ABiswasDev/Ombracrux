use crate::fs_guard::{
    capture_file_identity, is_symlink_or_reparse, open_verified_regular_file,
    read_verified_directory_entries, verify_path_matches_file_identity,
};
use crate::hygiene::HYGIENE_LOCK_FILE_NAME;
use crate::tar_policy::validate_portable_relative_path;

use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Arc;
use std::thread;
use zeroize::Zeroizing;

const CHANNEL_CAPACITY: usize = 2;

fn cancelled_io_error() -> io::Error {
    // Never use `ErrorKind::Interrupted` here: `std::io::copy` and `Write::write_all`
    // treat `Interrupted` as EINTR and spin forever in a tight retry loop.
    io::Error::other("Operation cancelled by user")
}

pub enum ArchiveMessage {
    Chunk(Zeroizing<Vec<u8>>),
    End,
    Cancelled,
    Error(String),
}

impl fmt::Debug for ArchiveMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chunk(bytes) => write!(
                f,
                "ArchiveMessage::Chunk(<REDACTED ({} bytes)>)",
                bytes.len()
            ),
            Self::End => f.write_str("ArchiveMessage::End"),
            Self::Cancelled => f.write_str("ArchiveMessage::Cancelled"),
            Self::Error(msg) => f.debug_tuple("ArchiveMessage::Error").field(msg).finish(),
        }
    }
}

/// Streams TAR bytes through bounded zeroizing memory buffers.
///
/// The channel holds at most two queued chunks. This is not the
/// application's total memory usage: the writer and consumer also
/// have their own buffers.
pub struct ChannelWriter {
    sender: SyncSender<ArchiveMessage>,
    buffer: Zeroizing<Vec<u8>>,
    chunk_size: usize,
    cancel: Arc<AtomicBool>,
}

impl ChannelWriter {
    pub fn new(sender: SyncSender<ArchiveMessage>, chunk_size: usize) -> Self {
        Self::new_cancellable(sender, chunk_size, Arc::new(AtomicBool::new(false)))
    }

    pub fn new_cancellable(
        sender: SyncSender<ArchiveMessage>,
        chunk_size: usize,
        cancel: Arc<AtomicBool>,
    ) -> Self {
        let chunk_size = chunk_size.max(1);

        Self {
            sender,
            buffer: Zeroizing::new(Vec::with_capacity(chunk_size)),
            chunk_size,
            cancel,
        }
    }

    fn check_cancelled(&self) -> io::Result<()> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(cancelled_io_error());
        }
        Ok(())
    }

    fn send_buffer(&mut self) -> io::Result<()> {
        self.check_cancelled()?;

        if self.buffer.is_empty() {
            return Ok(());
        }

        let chunk = std::mem::replace(
            &mut self.buffer,
            Zeroizing::new(Vec::with_capacity(self.chunk_size)),
        );

        self.sender.send(ArchiveMessage::Chunk(chunk)).map_err(|_| {
            if self.cancel.load(Ordering::Acquire) {
                cancelled_io_error()
            } else {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Encryption consumer stopped before archiving completed",
                )
            }
        })
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.check_cancelled()?;
        let mut consumed = 0;

        while consumed < input.len() {
            self.check_cancelled()?;
            let available = self.chunk_size - self.buffer.len();
            let count = available.min(input.len() - consumed);

            self.buffer
                .extend_from_slice(&input[consumed..consumed + count]);

            consumed += count;

            if self.buffer.len() == self.chunk_size {
                self.send_buffer()?;
            }
        }

        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.send_buffer()
    }
}

struct VerifiedFileReader<'a, F: FnOnce()> {
    file: &'a mut File,
    path: &'a Path,
    expected_size: u64,
    bytes_read: u64,
    cancel: &'a AtomicBool,
    on_first_read: Option<F>,
}

impl<F: FnOnce()> Read for VerifiedFileReader<'_, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(cancelled_io_error());
        }

        let count = self.file.read(buf)?;

        if count == 0 {
            if self.bytes_read < self.expected_size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Source file was truncated during archiving (expected {} bytes, read {}): {}",
                        self.expected_size,
                        self.bytes_read,
                        self.path.display()
                    ),
                ));
            }
            return Ok(0);
        }

        self.bytes_read = self.bytes_read.checked_add(count as u64).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Source file read length overflow: {}", self.path.display()),
            )
        })?;

        if self.bytes_read > self.expected_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Source file grew during archiving (expected {} bytes): {}",
                    self.expected_size,
                    self.path.display()
                ),
            ));
        }

        if let Some(hook) = self.on_first_read.take() {
            hook();
        }

        Ok(count)
    }
}

/// Appends a regular file using a best-effort per-file consistency check:
/// captures open-handle metadata and stable file identity, verifies the exact
/// byte count read into the TAR stream, probes for unexpected growth at EOF,
/// and rechecks both handle metadata and path identity after reading. This
/// detects common mid-split mutations (truncation, growth, timestamp updates,
/// and path swaps) but is not a filesystem snapshot.
fn append_verified_file_with_hook<W: Write, F: FnOnce()>(
    archive: &mut tar::Builder<W>,
    rel_path: &Path,
    entry_path: &Path,
    cancel: &AtomicBool,
    on_first_read: Option<F>,
) -> io::Result<()> {
    let mut file = open_verified_regular_file(entry_path)?;
    let pre_meta = file.metadata()?;

    if is_symlink_or_reparse(&pre_meta) || !pre_meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Source entry changed to a non-regular file during archiving: {}",
                entry_path.display()
            ),
        ));
    }

    let pre_identity = capture_file_identity(&file)?;
    let expected_size = pre_meta.len();
    let mut header = tar::Header::new_gnu();
    header.set_metadata(&pre_meta);

    let bytes_read = {
        let mut reader = VerifiedFileReader {
            file: &mut file,
            path: entry_path,
            expected_size,
            bytes_read: 0,
            cancel,
            on_first_read,
        };
        archive.append_data(&mut header, rel_path, &mut reader)?;
        reader.bytes_read
    };

    if bytes_read != expected_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Source file size changed during archiving (expected {} bytes, read {}): {}",
                expected_size,
                bytes_read,
                entry_path.display()
            ),
        ));
    }

    let mut extra_probe = Zeroizing::new([0u8; 1]);
    if file.read(&mut extra_probe[..])? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Source file grew during archiving (expected {} bytes): {}",
                expected_size,
                entry_path.display()
            ),
        ));
    }

    // 1. Check open-handle size and modification time first for in-place edits.
    let post_meta = file.metadata()?;
    if is_symlink_or_reparse(&post_meta)
        || !post_meta.is_file()
        || post_meta.len() != expected_size
        || post_meta.modified().ok() != pre_meta.modified().ok()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Source file was modified during archiving: {}",
                entry_path.display()
            ),
        ));
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if post_meta.last_write_time() != pre_meta.last_write_time()
            || post_meta.file_size() != pre_meta.file_size()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Source file was modified during archiving: {}",
                    entry_path.display()
                ),
            ));
        }
    }

    // 2. Re-verify the path entry against the captured file identity (dev/ino
    //    on Unix; handle-based volume serial + file index with metadata fallback
    //    on Windows) before checking Unix ctime.
    verify_path_matches_file_identity(entry_path, &pre_identity)?;

    // 3. Catch same-inode metadata or timestamp-preserving edits on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if post_meta.ctime() != pre_meta.ctime() || post_meta.ctime_nsec() != pre_meta.ctime_nsec()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Source file metadata changed during archiving: {}",
                    entry_path.display()
                ),
            ));
        }
    }

    Ok(())
}

fn append_directory_no_symlinks<W: Write>(
    archive: &mut tar::Builder<W>,
    root_dir: &Path,
    current_dir: &Path,
    cancel: &AtomicBool,
) -> io::Result<()> {
    if cancel.load(Ordering::Acquire) {
        return Err(cancelled_io_error());
    }

    let entries = read_verified_directory_entries(current_dir)?;

    for entry in entries {
        if cancel.load(Ordering::Acquire) {
            return Err(cancelled_io_error());
        }

        let entry_path = entry.path();
        let file_type = entry.file_type()?;

        if file_type.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Symlinks are not currently supported in source directories: {}",
                    entry_path.display()
                ),
            ));
        }

        // Skip only the internal root-level Hygiene coordination lock file.
        // Symlinks/reparse points are still rejected, and nested user files
        // sharing the same filename are preserved.
        if current_dir == root_dir
            && file_type.is_file()
            && entry.file_name() == OsStr::new(HYGIENE_LOCK_FILE_NAME)
        {
            let lock_meta = fs::symlink_metadata(&entry_path)?;
            if is_symlink_or_reparse(&lock_meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Symlinks are not currently supported in source directories: {}",
                        entry_path.display()
                    ),
                ));
            }
            continue;
        }

        let rel_path = entry_path
            .strip_prefix(root_dir)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;

        validate_portable_relative_path(rel_path)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;

        if file_type.is_dir() {
            let sub_meta = fs::symlink_metadata(&entry_path)?;
            if is_symlink_or_reparse(&sub_meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Symlinks are not currently supported in source directories: {}",
                        entry_path.display()
                    ),
                ));
            }
            if !sub_meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Subdirectory changed before archiving: {}",
                        entry_path.display()
                    ),
                ));
            }
            archive.append_dir(rel_path, &entry_path)?;
            append_directory_no_symlinks(archive, root_dir, &entry_path, cancel)?;
        } else if file_type.is_file() {
            append_verified_file_with_hook::<W, fn()>(
                archive,
                rel_path,
                &entry_path,
                cancel,
                None,
            )?;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Unsupported filesystem entry in source directory: {}",
                    entry_path.display()
                ),
            ));
        }
    }

    Ok(())
}

/// Builds a TAR archive directly into a bounded in-memory channel with
/// cooperative cancellation support and best-effort per-file mutation checks.
///
/// No plaintext TAR file is created on disk, and symbolic links are
/// strictly rejected during traversal. The receiver must require an
/// explicit End message; channel disconnection alone is never
/// considered successful completion.
pub fn stream_directory_to_memory_cancellable(
    src_dir: &Path,
    chunk_size: usize,
    cancel: Arc<AtomicBool>,
) -> Receiver<ArchiveMessage> {
    let (tx, rx) = sync_channel::<ArchiveMessage>(CHANNEL_CAPACITY);
    let status_tx = tx.clone();
    let src_dir = src_dir.to_path_buf();
    let chunk_size = chunk_size.max(1);

    thread::spawn(move || {
        let writer = ChannelWriter::new_cancellable(tx, chunk_size, Arc::clone(&cancel));
        let mut archive = tar::Builder::new(writer);
        archive.follow_symlinks(false);

        if let Err(error) = append_directory_no_symlinks(&mut archive, &src_dir, &src_dir, &cancel)
        {
            if cancel.load(Ordering::Acquire) {
                let _ = status_tx.send(ArchiveMessage::Cancelled);
            } else {
                let _ = status_tx.send(ArchiveMessage::Error(format!(
                    "Failed to archive directory: {error}"
                )));
            }
            return;
        }

        let mut writer = match archive.into_inner() {
            Ok(writer) => writer,
            Err(error) => {
                if cancel.load(Ordering::Acquire) {
                    let _ = status_tx.send(ArchiveMessage::Cancelled);
                } else {
                    let _ = status_tx.send(ArchiveMessage::Error(format!(
                        "Failed to finish TAR archive: {error}"
                    )));
                }
                return;
            }
        };

        if let Err(error) = writer.flush() {
            if cancel.load(Ordering::Acquire) {
                let _ = status_tx.send(ArchiveMessage::Cancelled);
            } else {
                let _ = status_tx.send(ArchiveMessage::Error(format!(
                    "Failed to flush TAR stream: {error}"
                )));
            }
            return;
        }

        // End is sent only after the TAR archive has finished
        // and all buffered archive bytes have been delivered.
        let _ = status_tx.send(ArchiveMessage::End);
    });

    rx
}

/// Builds a TAR archive directly into a bounded in-memory channel.
///
/// No plaintext TAR file is created on disk, and symbolic links are
/// strictly rejected during traversal. The receiver must require an
/// explicit End message; channel disconnection alone is never
/// considered successful completion.
pub fn stream_directory_to_memory(src_dir: &Path, chunk_size: usize) -> Receiver<ArchiveMessage> {
    stream_directory_to_memory_cancellable(src_dir, chunk_size, Arc::new(AtomicBool::new(false)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::{Duration, SystemTime};
    use tempfile::tempdir;

    #[test]
    fn archive_excludes_root_hygiene_lock_but_archives_nested_file_with_same_name() {
        let temp = tempdir().unwrap();
        let source = temp.path().join("source");
        let nested = source.join("nested");
        fs::create_dir_all(&nested).unwrap();

        fs::write(source.join(HYGIENE_LOCK_FILE_NAME), b"internal lock bytes").unwrap();
        fs::write(source.join("keep.txt"), b"user content").unwrap();
        fs::write(nested.join(HYGIENE_LOCK_FILE_NAME), b"nested user file").unwrap();

        let rx = stream_directory_to_memory(&source, 64 * 1024);
        let mut tar_bytes = Vec::new();
        let mut saw_end = false;

        while let Ok(msg) = rx.recv() {
            match msg {
                ArchiveMessage::Chunk(bytes) => tar_bytes.extend_from_slice(&bytes),
                ArchiveMessage::End => {
                    saw_end = true;
                    break;
                }
                ArchiveMessage::Cancelled => panic!("unexpected cancel"),
                ArchiveMessage::Error(err) => panic!("unexpected archive error: {err}"),
            }
        }
        assert!(saw_end);

        let mut tar_reader = tar::Archive::new(Cursor::new(tar_bytes));
        let mut paths = Vec::new();
        for entry in tar_reader.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().replace('\\', "/");
            if path == format!("nested/{HYGIENE_LOCK_FILE_NAME}") {
                let mut content = Vec::new();
                entry.read_to_end(&mut content).unwrap();
                assert_eq!(content, b"nested user file");
            }
            paths.push(path);
        }

        assert!(!paths.iter().any(|p| p == HYGIENE_LOCK_FILE_NAME));
        assert!(paths.iter().any(|p| p == "keep.txt"));
        assert!(paths
            .iter()
            .any(|p| p == &format!("nested/{HYGIENE_LOCK_FILE_NAME}")));
    }

    #[test]
    fn archive_stream_stops_promptly_when_cancelled() {
        let temp = tempdir().unwrap();
        let source = temp.path().join("source");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("data.bin"), vec![42u8; 64 * 1024]).unwrap();

        let cancel = Arc::new(AtomicBool::new(true));
        let rx = stream_directory_to_memory_cancellable(&source, 16 * 1024, cancel);

        let mut saw_cancelled = false;
        let mut saw_end = false;
        while let Ok(msg) = rx.recv() {
            match msg {
                ArchiveMessage::Cancelled => {
                    saw_cancelled = true;
                    break;
                }
                ArchiveMessage::End => {
                    saw_end = true;
                    break;
                }
                ArchiveMessage::Chunk(_) | ArchiveMessage::Error(_) => {}
            }
        }

        assert!(saw_cancelled);
        assert!(!saw_end);
    }

    #[test]
    fn archive_cancels_promptly_mid_file_copy_without_spinning() {
        let temp = tempdir().unwrap();
        let file_path = temp.path().join("mid_cancel.bin");
        // Larger than `io::copy`'s internal buffer so multiple `read()` calls occur.
        fs::write(&file_path, vec![0x77u8; 128 * 1024]).unwrap();

        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_trigger = Arc::clone(&cancel);
        let mut archive = tar::Builder::new(Vec::new());

        let err = append_verified_file_with_hook(
            &mut archive,
            Path::new("mid_cancel.bin"),
            &file_path,
            &cancel,
            Some(move || {
                cancel_trigger.store(true, Ordering::Release);
            }),
        )
        .unwrap_err();

        assert!(
            err.to_string().contains("cancelled by user"),
            "expected cancellation error, got: {err}"
        );
    }

    #[test]
    fn archive_detects_file_truncated_during_reading() {
        let temp = tempdir().unwrap();
        let file_path = temp.path().join("mutated_truncate.bin");
        fs::write(&file_path, vec![0xAAu8; 16 * 1024]).unwrap();

        let cancel = AtomicBool::new(false);
        let mut archive = tar::Builder::new(Vec::new());
        let path_for_hook = file_path.clone();

        let err = append_verified_file_with_hook(
            &mut archive,
            Path::new("mutated_truncate.bin"),
            &file_path,
            &cancel,
            Some(move || {
                let f = fs::OpenOptions::new()
                    .write(true)
                    .open(&path_for_hook)
                    .unwrap();
                f.set_len(4 * 1024).unwrap();
            }),
        )
        .unwrap_err();

        assert!(
            err.to_string().contains("truncated during archiving"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn archive_detects_file_extended_during_reading() {
        let temp = tempdir().unwrap();
        let file_path = temp.path().join("mutated_grow.bin");
        fs::write(&file_path, vec![0xBBu8; 16 * 1024]).unwrap();

        let cancel = AtomicBool::new(false);
        let mut archive = tar::Builder::new(Vec::new());
        let path_for_hook = file_path.clone();

        let err = append_verified_file_with_hook(
            &mut archive,
            Path::new("mutated_grow.bin"),
            &file_path,
            &cancel,
            Some(move || {
                let mut f = fs::OpenOptions::new()
                    .append(true)
                    .open(&path_for_hook)
                    .unwrap();
                f.write_all(&[0xCCu8; 4096]).unwrap();
            }),
        )
        .unwrap_err();

        assert!(
            err.to_string().contains("grew during archiving"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn archive_detects_same_size_in_place_modification_during_reading() {
        let temp = tempdir().unwrap();
        let file_path = temp.path().join("mutated_inplace.bin");
        fs::write(&file_path, vec![0x11u8; 16 * 1024]).unwrap();

        let cancel = AtomicBool::new(false);
        let mut archive = tar::Builder::new(Vec::new());
        let path_for_hook = file_path.clone();

        let err = append_verified_file_with_hook(
            &mut archive,
            Path::new("mutated_inplace.bin"),
            &file_path,
            &cancel,
            Some(move || {
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .open(&path_for_hook)
                    .unwrap();
                f.write_all(&[0x22u8; 16]).unwrap();
                let shifted = SystemTime::now() + Duration::from_secs(5);
                f.set_modified(shifted).unwrap();
            }),
        )
        .unwrap_err();

        assert!(
            err.to_string().contains("modified during archiving")
                || err
                    .to_string()
                    .contains("metadata changed during archiving"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn archive_detects_atomic_path_replacement_during_reading() {
        let temp = tempdir().unwrap();
        let file_path = temp.path().join("replaced.bin");
        let replacement_path = temp.path().join("replacement.tmp");
        fs::write(&file_path, vec![0x33u8; 16 * 1024]).unwrap();

        let cancel = AtomicBool::new(false);
        let mut archive = tar::Builder::new(Vec::new());
        let target_for_hook = file_path.clone();
        let replacement_for_hook = replacement_path.clone();

        let err = append_verified_file_with_hook(
            &mut archive,
            Path::new("replaced.bin"),
            &file_path,
            &cancel,
            Some(move || {
                fs::write(&replacement_for_hook, vec![0x44u8; 16 * 1024]).unwrap();
                fs::rename(&replacement_for_hook, &target_for_hook).unwrap();
            }),
        )
        .unwrap_err();

        assert!(
            err.to_string()
                .contains("Detected concurrent file replacement during archiving"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn archive_stream_rejects_symlinks_in_source_directory() {
        use std::os::unix::fs::symlink;

        let temp = tempdir().unwrap();
        let outside = temp.path().join("outside.txt");
        let source = temp.path().join("source");
        fs::create_dir_all(&source).unwrap();
        fs::write(&outside, b"secret outside file").unwrap();

        let link_path = source.join("escape_link.txt");
        symlink(&outside, &link_path).unwrap();

        let rx = stream_directory_to_memory(&source, 64 * 1024);

        let mut saw_error = false;
        let mut saw_end = false;

        while let Ok(msg) = rx.recv() {
            match msg {
                ArchiveMessage::Error(err) => {
                    assert!(err.contains("Symlinks are not currently supported"));
                    saw_error = true;
                    break;
                }
                ArchiveMessage::End => {
                    saw_end = true;
                    break;
                }
                ArchiveMessage::Chunk(_) | ArchiveMessage::Cancelled => {}
            }
        }

        assert!(
            saw_error,
            "Expected symlink in source directory to fail archiving"
        );
        assert!(
            !saw_end,
            "Archive stream must not emit End when a symlink is rejected"
        );
    }

    #[cfg(unix)]
    #[test]
    fn archive_stream_rejects_symlinked_subdirectory() {
        use std::os::unix::fs::symlink;

        let temp = tempdir().unwrap();
        let external_dir = temp.path().join("external_dir");
        let source = temp.path().join("source");
        fs::create_dir_all(&external_dir).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(external_dir.join("outside.txt"), b"external data").unwrap();

        symlink(&external_dir, source.join("linked_subdir")).unwrap();

        let rx = stream_directory_to_memory(&source, 64 * 1024);

        let mut saw_error = false;
        while let Ok(msg) = rx.recv() {
            if let ArchiveMessage::Error(err) = msg {
                assert!(err.contains("Symlinks are not currently supported"));
                saw_error = true;
                break;
            }
        }

        assert!(saw_error, "Expected symlinked subdirectory to be rejected");
    }

    #[cfg(unix)]
    #[test]
    fn archive_stream_rejects_windows_nonportable_filenames() {
        let temp = tempdir().unwrap();
        let source = temp.path().join("source");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("CON.txt"), b"reserved device name").unwrap();

        let rx = stream_directory_to_memory(&source, 64 * 1024);

        let mut saw_error = false;
        let mut saw_end = false;
        while let Ok(msg) = rx.recv() {
            match msg {
                ArchiveMessage::Error(err) => {
                    assert!(err.contains("Windows reserved device name"));
                    saw_error = true;
                    break;
                }
                ArchiveMessage::End => {
                    saw_end = true;
                    break;
                }
                ArchiveMessage::Chunk(_) | ArchiveMessage::Cancelled => {}
            }
        }

        assert!(saw_error);
        assert!(!saw_end);
    }
}
