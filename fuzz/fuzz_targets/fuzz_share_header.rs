#![no_main]

use libfuzzer_sys::fuzz_target;
use ombracrux_core::format::{CipherSuite, ShareHeader};
use ombracrux_core::shares::reconstruct_key;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    if let Ok(code) = std::str::from_utf8(data) {
        let _ = CipherSuite::from_code(code);
    }

    let Ok(header) = ShareHeader::read_from(Cursor::new(data)) else {
        return;
    };

    // Debug output must never leak raw Shamir fragment bytes.
    let debug_str = format!("{header:?}");
    assert!(debug_str.contains("<REDACTED"));

    // Any validated header must round-trip cleanly with exact wire length.
    let mut reserialized = Vec::with_capacity(header.cipher_suite.serialized_header_len());
    header
        .write_to(&mut reserialized)
        .expect("validated header must serialize");
    assert_eq!(
        reserialized.len(),
        header.cipher_suite.serialized_header_len()
    );

    let reparsed = ShareHeader::read_from(Cursor::new(&reserialized))
        .expect("reserialized header must parse cleanly");
    assert_eq!(reparsed.version, header.version);
    assert_eq!(reparsed.cipher_suite, header.cipher_suite);
    assert_eq!(reparsed.bundle_id, header.bundle_id);
    assert_eq!(reparsed.total_shares, header.total_shares);
    assert_eq!(reparsed.threshold, header.threshold);
    assert_eq!(reparsed.share_index, header.share_index);
    assert_eq!(reparsed.base_nonce_prefix, header.base_nonce_prefix);
    assert_eq!(
        reparsed.ssss_share_data.as_slice(),
        header.ssss_share_data.as_slice()
    );
    assert_eq!(reparsed.header_auth, header.header_auth);

    // Header MAC verification and Shamir recovery must never panic on arbitrary bytes.
    let dummy_key = vec![0xA5u8; header.cipher_suite.master_key_len()];
    let _ = header.verify_auth(&dummy_key);
    let _ = reconstruct_key(
        &[&header.ssss_share_data],
        1,
        header.cipher_suite.master_key_len(),
    );
});