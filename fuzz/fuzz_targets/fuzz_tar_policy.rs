#![no_main]

use libfuzzer_sys::fuzz_target;
use ombracrux_core::tar_policy::TarPolicyValidator;
use std::io::{self, Cursor};
use std::path::Component;
use tar::{Archive, EntryType};

fuzz_target!(|data: &[u8]| {
    let mut archive = Archive::new(Cursor::new(data));
    let Ok(entries) = archive.entries() else {
        return;
    };

    let mut validator = TarPolicyValidator::new();
    for entry_result in entries {
        let Ok(mut entry) = entry_result else {
            break;
        };

        if validator.validate_entry(&entry).is_err() {
            break;
        }

        // Security invariant: accepted entries must be regular files or directories only.
        let entry_type = entry.header().entry_type();
        assert!(
            matches!(entry_type, EntryType::Regular | EntryType::Directory),
            "validator accepted unsupported entry type: {entry_type:?}"
        );

        // Security invariant: accepted paths must stay strictly relative.
        if let Ok(path) = entry.path() {
            for component in path.components() {
                assert!(
                    !matches!(
                        component,
                        Component::ParentDir | Component::RootDir | Component::Prefix(_)
                    ),
                    "validator accepted unsafe path: {}",
                    path.display()
                );
            }
        }

        if io::copy(&mut entry, &mut io::sink()).is_err() {
            break;
        }
    }
});