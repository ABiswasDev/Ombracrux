use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Component, Path};
use tar::{Entry, EntryType};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidatedEntryKind {
    File,
    Directory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathSlot {
    File,
    ImplicitDir,
    ExplicitDir,
}

/// Stateful TAR entry validator shared by both dry-run verification and
/// restoration so both pipelines enforce the exact same security policy.
///
/// Policy rules:
/// - Only `EntryType::Regular` and `EntryType::Directory` are accepted
///   (symlinks, hard links, FIFOs, devices, and special entries are rejected).
/// - Paths must be non-empty, strictly relative, valid UTF-8, and free of `..`,
///   root, or Windows prefix components (evaluated on the resolved PAX/GNU path).
/// - Path segments must be portable across Windows and POSIX filesystems (no
///   reserved DOS device names, illegal characters, or trailing dots/spaces).
/// - Duplicate paths (including `./a.txt` vs `a.txt`) are rejected.
/// - Conflicting file/directory paths (including `file` followed by
///   `file/child` or `dir/child` followed by `dir` as a file) are rejected.
#[derive(Debug, Default)]
pub struct TarPolicyValidator {
    seen: HashMap<Vec<OsString>, PathSlot>,
}

impl TarPolicyValidator {
    pub fn new() -> Self {
        Self {
            seen: HashMap::new(),
        }
    }

    pub fn validate_entry<R: Read>(
        &mut self,
        entry: &Entry<'_, R>,
    ) -> io::Result<ValidatedEntryKind> {
        let path = entry.path()?.into_owned();
        let entry_type = entry.header().entry_type();
        self.validate_path_and_type(&path, entry_type)
    }

    pub fn validate_path_and_type(
        &mut self,
        path: &Path,
        entry_type: EntryType,
    ) -> io::Result<ValidatedEntryKind> {
        let kind = match entry_type {
            EntryType::Regular => ValidatedEntryKind::File,
            EntryType::Directory => ValidatedEntryKind::Directory,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Unsupported TAR entry type in archive: {}", path.display()),
                ));
            }
        };

        let normalized = normalize_safe_relative_components(path)?;

        // Every strict ancestor prefix must be a directory, never a previously seen file.
        for prefix_len in 1..normalized.len() {
            let prefix = normalized[..prefix_len].to_vec();
            match self.seen.get(&prefix) {
                Some(PathSlot::File) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "Archive path conflicts with an existing regular file: {}",
                            path.display()
                        ),
                    ));
                }
                Some(PathSlot::ImplicitDir | PathSlot::ExplicitDir) => {}
                None => {
                    self.seen.insert(prefix, PathSlot::ImplicitDir);
                }
            }
        }

        match kind {
            ValidatedEntryKind::File => {
                if let Some(existing) = self.seen.get(&normalized) {
                    let message = match existing {
                        PathSlot::File => {
                            format!("Duplicate archive entry path detected: {}", path.display())
                        }
                        PathSlot::ImplicitDir | PathSlot::ExplicitDir => format!(
                            "Archive file path conflicts with an existing directory: {}",
                            path.display()
                        ),
                    };
                    return Err(io::Error::new(io::ErrorKind::InvalidData, message));
                }
                self.seen.insert(normalized, PathSlot::File);
            }
            ValidatedEntryKind::Directory => match self.seen.get(&normalized) {
                None | Some(PathSlot::ImplicitDir) => {
                    self.seen.insert(normalized, PathSlot::ExplicitDir);
                }
                Some(PathSlot::ExplicitDir) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Duplicate archive entry path detected: {}", path.display()),
                    ));
                }
                Some(PathSlot::File) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "Archive directory path conflicts with an existing regular file: {}",
                            path.display()
                        ),
                    ));
                }
            },
        }

        Ok(kind)
    }
}

/// Validates that a relative archive path is safe and portable across POSIX
/// and Windows filesystems.
pub fn validate_portable_relative_path(path: &Path) -> io::Result<()> {
    normalize_safe_relative_components(path).map(|_| ())
}

fn is_windows_reserved_device_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_windows_portable_segment(segment: &str, full_path: &Path) -> io::Result<()> {
    if segment.ends_with(' ') || segment.ends_with('.') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Archive path segment cannot end with a space or dot for cross-platform safety: {}",
                full_path.display()
            ),
        ));
    }

    if segment
        .chars()
        .any(|ch| ch <= '\u{001F}' || matches!(ch, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Archive path contains characters disallowed on Windows: {}",
                full_path.display()
            ),
        ));
    }

    if is_windows_reserved_device_name(segment) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Archive path uses a Windows reserved device name: {}",
                full_path.display()
            ),
        ));
    }

    Ok(())
}

fn normalize_safe_relative_components(path: &Path) -> io::Result<Vec<OsString>> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Archive contains an empty entry path",
        ));
    }

    let mut normalized = Vec::new();

    for component in path.components() {
        match component {
            Component::Normal(segment) => {
                if segment.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Unsafe archive entry path detected: {}", path.display()),
                    ));
                }
                let name = segment.to_str().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Archive entry path is not valid UTF-8: {}", path.display()),
                    )
                })?;
                validate_windows_portable_segment(name, path)?;
                normalized.push(segment.to_os_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Unsafe archive entry path detected: {}", path.display()),
                ));
            }
        }
    }

    if normalized.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Unsafe archive entry path detected: {}", path.display()),
        ));
    }

    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::validate_portable_relative_path;
    use crate::archive::ArchiveMessage;
    use crate::crypto::encrypt_pipeline;
    use crate::format::CipherSuite;
    use crate::restore::restore_pipeline_classified;
    use crate::verify::verify_payload_stream;
    use std::fs;
    use std::io::Cursor;
    use std::path::Path;
    use std::sync::mpsc::sync_channel;
    use tempfile::tempdir;
    use zeroize::Zeroizing;

    fn append_raw_tar_entry(
        tar_bytes: &mut Vec<u8>,
        raw_name: &[u8],
        entry_type: tar::EntryType,
        data: &[u8],
    ) {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_entry_type(entry_type);
        header.set_mode(if entry_type.is_dir() { 0o755 } else { 0o644 });
        let name_buf = &mut header.as_gnu_mut().unwrap().name;
        name_buf.fill(0);
        name_buf[..raw_name.len()].copy_from_slice(raw_name);
        header.set_cksum();

        tar_bytes.extend_from_slice(header.as_bytes());
        tar_bytes.extend_from_slice(data);
        let remainder = data.len() % 512;
        if remainder != 0 {
            tar_bytes.extend(std::iter::repeat_n(0u8, 512 - remainder));
        }
    }

    fn make_pax_record(key: &str, value: &str) -> Vec<u8> {
        let body = format!(" {key}={value}\n");
        let mut len = body.len() + 1;
        loop {
            let candidate = format!("{len}{body}");
            if candidate.len() == len {
                return candidate.into_bytes();
            }
            len = candidate.len();
        }
    }

    fn encrypt_raw_tar(tar_bytes: Vec<u8>) -> (Vec<u8>, CipherSuite, [u8; 32], [u8; 16], [u8; 16]) {
        let suite = CipherSuite::XChaCha20Poly1305;
        let key = [0x44u8; 32];
        let bundle_id = [0x55u8; 16];
        let nonce_prefix = [0x66u8; 16];

        let (tx, rx) = sync_channel(2);
        tx.send(ArchiveMessage::Chunk(Zeroizing::new(tar_bytes)))
            .unwrap();
        tx.send(ArchiveMessage::End).unwrap();
        drop(tx);

        let mut encrypted = Vec::new();
        encrypt_pipeline(
            rx,
            vec![&mut encrypted],
            suite,
            &key,
            bundle_id,
            nonce_prefix,
        )
        .unwrap();
        (encrypted, suite, key, bundle_id, nonce_prefix)
    }

    fn assert_both_verify_and_restore_reject(tar_bytes: Vec<u8>, expected_substring: &str) {
        let (encrypted, suite, key, bundle_id, nonce_prefix) = encrypt_raw_tar(tar_bytes);

        let verify_err = verify_payload_stream(
            Cursor::new(&encrypted),
            suite,
            &key,
            bundle_id,
            nonce_prefix,
        )
        .unwrap_err()
        .to_string();
        assert!(
            verify_err.contains(expected_substring),
            "verify error '{verify_err}' did not contain '{expected_substring}'"
        );

        let dest = tempdir().unwrap();
        let restore_err = restore_pipeline_classified(
            Cursor::new(&encrypted),
            suite,
            &key,
            bundle_id,
            nonce_prefix,
            dest.path(),
        )
        .unwrap_err();
        assert!(
            restore_err.is_recoverable_with_another_share(),
            "malicious TAR entry should be classified as PayloadOrArchive, got: {restore_err}"
        );
        let restore_msg = restore_err.to_string();
        assert!(
            restore_msg.contains(expected_substring),
            "restore error '{restore_msg}' did not contain '{expected_substring}'"
        );

        // No temporary staging or published output directories may survive rejection.
        for entry in fs::read_dir(dest.path()).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with(".ombracrx-restore-") && !name.starts_with("Ombracrux-Restored-"),
                "unexpected leftover directory after rejected restore: {name}"
            );
        }
    }

    #[test]
    fn verify_and_restore_identically_reject_malicious_authenticated_tar_entries() {
        // 1. Parent-directory traversal
        let mut traversal = Vec::new();
        append_raw_tar_entry(
            &mut traversal,
            b"../../outside.txt",
            tar::EntryType::Regular,
            b"x",
        );
        traversal.extend_from_slice(&[0u8; 1024]);
        assert_both_verify_and_restore_reject(traversal, "Unsafe archive entry path");

        // 2. Absolute path
        let mut absolute = Vec::new();
        append_raw_tar_entry(&mut absolute, b"/etc/passwd", tar::EntryType::Regular, b"x");
        absolute.extend_from_slice(&[0u8; 1024]);
        assert_both_verify_and_restore_reject(absolute, "Unsafe archive entry path");

        // 3. Symlink
        let mut symlink_tar = Vec::new();
        append_raw_tar_entry(&mut symlink_tar, b"link_out", tar::EntryType::Symlink, b"");
        symlink_tar.extend_from_slice(&[0u8; 1024]);
        assert_both_verify_and_restore_reject(symlink_tar, "Unsupported TAR entry type");

        // 4. Hard link
        let mut hardlink_tar = Vec::new();
        append_raw_tar_entry(
            &mut hardlink_tar,
            b"good.txt",
            tar::EntryType::Regular,
            b"hi",
        );
        append_raw_tar_entry(&mut hardlink_tar, b"hard.txt", tar::EntryType::Link, b"");
        hardlink_tar.extend_from_slice(&[0u8; 1024]);
        assert_both_verify_and_restore_reject(hardlink_tar, "Unsupported TAR entry type");

        // 5. FIFO
        let mut fifo_tar = Vec::new();
        append_raw_tar_entry(&mut fifo_tar, b"pipe", tar::EntryType::Fifo, b"");
        fifo_tar.extend_from_slice(&[0u8; 1024]);
        assert_both_verify_and_restore_reject(fifo_tar, "Unsupported TAR entry type");

        // 6. Character device
        let mut char_dev_tar = Vec::new();
        append_raw_tar_entry(&mut char_dev_tar, b"devnull", tar::EntryType::Char, b"");
        char_dev_tar.extend_from_slice(&[0u8; 1024]);
        assert_both_verify_and_restore_reject(char_dev_tar, "Unsupported TAR entry type");

        // 7. Duplicate filename (normalized ./dup.txt vs dup.txt)
        let mut dup_tar = Vec::new();
        append_raw_tar_entry(&mut dup_tar, b"dup.txt", tar::EntryType::Regular, b"one");
        append_raw_tar_entry(&mut dup_tar, b"./dup.txt", tar::EntryType::Regular, b"two");
        dup_tar.extend_from_slice(&[0u8; 1024]);
        assert_both_verify_and_restore_reject(dup_tar, "Duplicate archive entry path");

        // 8. File followed by directory with the same path
        let mut file_then_dir = Vec::new();
        append_raw_tar_entry(
            &mut file_then_dir,
            b"collide",
            tar::EntryType::Regular,
            b"abc",
        );
        append_raw_tar_entry(
            &mut file_then_dir,
            b"collide/",
            tar::EntryType::Directory,
            b"",
        );
        file_then_dir.extend_from_slice(&[0u8; 1024]);
        assert_both_verify_and_restore_reject(
            file_then_dir,
            "conflicts with an existing regular file",
        );

        // 9. File followed by nested child under that file
        let mut file_then_child = Vec::new();
        append_raw_tar_entry(
            &mut file_then_child,
            b"collide",
            tar::EntryType::Regular,
            b"abc",
        );
        append_raw_tar_entry(
            &mut file_then_child,
            b"collide/child.txt",
            tar::EntryType::Regular,
            b"def",
        );
        file_then_child.extend_from_slice(&[0u8; 1024]);
        assert_both_verify_and_restore_reject(
            file_then_child,
            "conflicts with an existing regular file",
        );

        // 10. Directory followed by regular file with the same path
        let mut dir_then_file = Vec::new();
        append_raw_tar_entry(
            &mut dir_then_file,
            b"collide/",
            tar::EntryType::Directory,
            b"",
        );
        append_raw_tar_entry(
            &mut dir_then_file,
            b"collide",
            tar::EntryType::Regular,
            b"abc",
        );
        dir_then_file.extend_from_slice(&[0u8; 1024]);
        assert_both_verify_and_restore_reject(
            dir_then_file,
            "conflicts with an existing directory",
        );

        // 11. PAX extended header injecting traversal path over a benign USTAR filename
        let mut pax_escape = Vec::new();
        let pax_data = make_pax_record("path", "../pax_escape.txt");
        append_raw_tar_entry(
            &mut pax_escape,
            b"PaxHeader",
            tar::EntryType::XHeader,
            &pax_data,
        );
        append_raw_tar_entry(
            &mut pax_escape,
            b"innocent.txt",
            tar::EntryType::Regular,
            b"x",
        );
        pax_escape.extend_from_slice(&[0u8; 1024]);
        assert_both_verify_and_restore_reject(pax_escape, "Unsafe archive entry path");
    }

    #[test]
    fn verify_and_restore_identically_reject_windows_nonportable_paths() {
        // Legitimate lookalike filenames and dotfiles remain allowed.
        for valid in [
            ".gitignore",
            "nested/.ombracrux.lock",
            "console.txt",
            "auxiliary.md",
            "null.bin",
            "com10.log",
            "archive.tar.gz",
        ] {
            validate_portable_relative_path(Path::new(valid))
                .unwrap_or_else(|e| panic!("expected '{valid}' to be allowed, got: {e}"));
        }

        // Windows reserved device names (with or without extensions, case-insensitive).
        for (bad_name, expected_msg) in [
            (b"CON".as_slice(), "Windows reserved device name"),
            (b"con.txt".as_slice(), "Windows reserved device name"),
            (b"NUL.tar.gz".as_slice(), "Windows reserved device name"),
            (b"sub/LPT9.dat".as_slice(), "Windows reserved device name"),
            (b"AUX/file.txt".as_slice(), "Windows reserved device name"),
            (
                b"report:final.txt".as_slice(),
                "characters disallowed on Windows",
            ),
            (b"query?.txt".as_slice(), "characters disallowed on Windows"),
            (
                b"pipe|name.txt".as_slice(),
                "characters disallowed on Windows",
            ),
            (b"trailing.".as_slice(), "cannot end with a space or dot"),
            (b"trailing ".as_slice(), "cannot end with a space or dot"),
            (
                b"dir./file.txt".as_slice(),
                "cannot end with a space or dot",
            ),
        ] {
            let mut tar_bytes = Vec::new();
            append_raw_tar_entry(&mut tar_bytes, bad_name, tar::EntryType::Regular, b"data");
            tar_bytes.extend_from_slice(&[0u8; 1024]);
            assert_both_verify_and_restore_reject(tar_bytes, expected_msg);
        }
    }
}
