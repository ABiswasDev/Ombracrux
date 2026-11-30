use crate::fs_guard::{
    is_symlink_or_reparse, open_verified_regular_file, read_verified_directory_entries,
};

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Arc;
use std::thread;
use zeroize::Zeroizing;

const CHANNEL_CAPACITY: usize = 2;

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
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Operation cancelled by user",
            ));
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
            if self.cancel.load(Ordering::Relaxed) {
                io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user")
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

fn append_directory_no_symlinks<W: Write>(
    archive: &mut tar::Builder<W>,
    root_dir: &Path,
    current_dir: &Path,
    cancel: &AtomicBool,
) -> io::Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Operation cancelled by user",
        ));
    }

    let entries = read_verified_directory_entries(current_dir)?;

    for entry in entries {
        if cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Operation cancelled by user",
            ));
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

        let rel_path = entry_path
            .strip_prefix(root_dir)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;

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
            let mut file = open_verified_regular_file(&entry_path)?;
            archive.append_file(rel_path, &mut file)?;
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
/// cooperative cancellation support.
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
            if error.kind() == io::ErrorKind::Interrupted || cancel.load(Ordering::Relaxed) {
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
                if error.kind() == io::ErrorKind::Interrupted || cancel.load(Ordering::Relaxed) {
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
            if error.kind() == io::ErrorKind::Interrupted || cancel.load(Ordering::Relaxed) {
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
    use tempfile::tempdir;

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
}
