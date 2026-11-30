#![no_main]

use libfuzzer_sys::fuzz_target;
use ombracrux_core::format::CipherSuite;
use ombracrux_core::verify::verify_payload_stream;
use std::io::Cursor;

const SUITES: [CipherSuite; 3] = [
    CipherSuite::XChaCha20Poly1305,
    CipherSuite::Aes256GcmSiv,
    CipherSuite::CascadedXChaChaAes256GcmSiv,
];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, stream)) = data.split_first() else {
        return;
    };

    let suite = SUITES[(selector as usize) % SUITES.len()];
    let key = vec![0x42u8; suite.master_key_len()];
    let bundle_id = [0x11u8; 16];
    let nonce_prefix = [0x22u8; 16];

    let _ = verify_payload_stream(Cursor::new(stream), suite, &key, bundle_id, nonce_prefix);
});