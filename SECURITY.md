# Security Policy & Cryptographic Specification

## Supported Versions

Ombracrux is under active R&D. Security fixes are applied to the `main` branch and shipped in the latest tagged release.

* **Supported Wire Format:** `v5` (multi-cipher authenticated format, shared across Desktop GUI and `ombracrux-cli`).
* **Unsupported Wire Formats:** Legacy `v4` and earlier headers are explicitly rejected with an unsupported version error. No silent downgrade path exists.

---

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or discussions. Public disclosure before a fix is available puts users at risk.

Report vulnerabilities, memory-handling flaws, filesystem bypasses, or cryptographic defects privately:

* **Email:** [ombraveil.choice471@passinbox.com](mailto:ombraveil.choice471@passinbox.com)
* **LinkedIn:** Direct message the [Ombraveil LinkedIn Page](https://www.linkedin.com/company/ombraveil/)

### What to Include

* A concise description of the vulnerability, affected component (`ombracrux-core`, `apps/cli`, or `src-tauri`), and potential impact.
* The exact Ombracrux version or commit hash and host OS.
* Step-by-step reproduction instructions or a minimal proof-of-concept fixture.

### Response Protocol

1. **Acknowledgment:** Receipt will be confirmed privately as soon as possible.
2. **Triage & Patching:** If validated, a fix and regression test will be engineered and released promptly.
3. **Attribution:** With your explicit consent, you will be credited in the release notes for responsible disclosure.

---

## Wire Format Specification (`v5`)

Every `.ombracrx` share file consists of a fixed-structure **Share Header** followed immediately by a sequence of **Length-Prefixed AEAD Payload Frames**, ending with a mandatory **Authenticated Final Closure Record**. All multi-byte integers are big-endian.

### 1. Share Header Layout

* **256-bit suites (`XChaCha20-Poly1305`, `AES-256-GCM-SIV`):** `113 bytes` total (`33-byte` Shamir share fragment).
* **512-bit Cascaded suite:** `145 bytes` total (`65-byte` Shamir share fragment).

| Byte Offset | Size (Bytes) | Field | Description |
| :--- | :---: | :--- | :--- |
| `0..8` | 8 | `magic` | ASCII magic bytes identifying an Ombracrux share |
| `8..10` | 2 | `version` | Format version (`u16` BE = `5`) |
| `10` | 1 | `cipher_suite` | Cipher suite ID (`u8`) |
| `11..27` | 16 | `bundle_id` | Random CSPRNG (`OsRng`) identifier shared by all shares in the vault |
| `27` | 1 | `total_shares` | Total shares generated ($N$, `2..=255`) |
| `28` | 1 | `threshold` | Minimum shares required to recover ($T$, `1..=N`) |
| `29` | 1 | `share_index` | 1-based unique index for this share (`1..=N`) |
| `30..46` | 16 | `base_nonce_prefix` | Random CSPRNG (`OsRng`) nonce prefix shared by the bundle |
| `46..48` | 2 | `ssss_len` | Byte length of `ssss_share_data` (`u16` BE: `33` or `65`) |
| `48..(48+ssss_len)` | 33 or 65 | `ssss_share_data` | Raw `sharks` Shamir fragment over $GF(2^8)$ |
| Last 32 bytes | 32 | `header_auth` | `HMAC-SHA256` authentication tag over all preceding header fields |

#### Header Authentication & Key Derivation
* The master key (32 bytes for 256-bit suites; 64 bytes for 512-bit Cascaded) is generated via `OsRng` and split into $N$ shares with threshold $T$ using `sharks` over $GF(2^8)$.
* A dedicated 32-byte header authentication subkey is derived from the master key via `HKDF-SHA256` (scoped to `bundle_id` and domain-separated info context).
* `header_auth` is computed as `HMAC-SHA256` over all serialized header fields preceding the tag.
* During `verify` and `restore`, Ombracrux reconstructs the candidate master key from the supplied Shamir fragments and verifies `header_auth` in constant time on **every supplied share header** before decrypting any payload bytes.

---

### 2. Payload Stream Framing & AEAD Construction

Plaintext TAR output is split into ordered chunks of at most `CHUNK_SIZE = 1,048,576` bytes (`1 MiB`). Each encrypted frame is written as:

```plaintext
[ frame_len: u32 (Big-Endian) ] [ ciphertext || auth_tag(s) ]
```

#### Nonce Derivation (Per Chunk)
* **XChaCha20-Poly1305 (24-byte nonce):** `base_nonce_prefix[0..16] || chunk_index.to_be_bytes()` (`8` bytes).
* **AES-256-GCM-SIV (12-byte nonce):** `base_nonce_prefix[0..4] || chunk_index.to_be_bytes()` (`8` bytes).

#### Associated Data (AAD) Layout (41 Bytes)
Every AEAD operation binds the exact chunk position, vault identity, cipher suite, cascade layer, and final-record state into a 41-byte AAD:

| Byte Offset | Size (Bytes) | Field | Value |
| :--- | :---: | :--- | :--- |
| `0..2` | 2 | `version` | `5u16` (BE) |
| `2` | 1 | `cipher_suite` | Cipher suite ID (`u8`) |
| `3` | 1 | `layer_id` | `0x00` single-layer, `0x01` cascade inner AES, `0x02` cascade outer XChaCha20 |
| `4..20` | 16 | `bundle_id` | 16-byte bundle identifier from header |
| `20..28` | 8 | `chunk_index` | 0-based sequential chunk index (`u64` BE); equals `total_chunks` on EOF record |
| `28..32` | 4 | `plaintext_len` | Chunk plaintext length (`u32` BE); `0` on EOF record |
| `32..40` | 8 | `total_plaintext_len` | `0` on data chunks; exact cumulative plaintext bytes (`u64` BE) on EOF record |
| `40` | 1 | `is_final` | `0` on data chunks; `1` on EOF closure record |

#### Cascaded Suite Composition (`512-bit`)
* Master key bytes `0..32` key the **inner** `AES-256-GCM-SIV` cipher (`layer_id = 0x01`).
* Master key bytes `32..64` key the **outer** `XChaCha20-Poly1305` cipher (`layer_id = 0x02`).
* On encryption, plaintext is sealed with the inner cipher (producing `plaintext_len + 16` bytes), and that inner ciphertext is sealed with the outer cipher (producing `plaintext_len + 32` bytes).
* On decryption and verification, the outer `XChaCha20-Poly1305` tag is verified before the inner `AES-256-GCM-SIV` layer is opened.

#### Final Closure Record & Trailing-Byte Rejection
* After the final data chunk, Ombracrux emits an empty-plaintext (`0`-byte) AEAD record with `is_final = 1`, `chunk_index = total_chunks`, and `total_plaintext_len` set to the exact uncompressed TAR byte count.
* Its `frame_len` equals `tag_overhead` (`16` bytes for single-layer suites; `32` bytes for Cascaded).
* Both `verify` and `restore` fail if the final closure record is missing, fails authentication, or is followed by even a single trailing byte.

#### Frozen Golden Fixtures
* Immutable canonical `v5` binary fixtures for all three cipher suites live under `crates/ombracrux-core/tests/fixtures/v5/` and are verified on every CI run by `golden_v5.rs` and `apps/cli/tests/interop_tests.rs`.

---

## Dependency & Third-Party Audit Boundaries

Ombracrux strives for complete transparency about what has and has not been independently audited:

| Component / Crate | Role in Ombracrux | Audit Status & Notes |
| :--- | :--- | :--- |
| **Ombracrux** (`ombracrux-core`, `apps/cli`, `src-tauri`) | Threshold orchestration, `v5` framing, `fs_guard`, staging, GUI/CLI | **Not independently audited.** Covered by 55 automated unit, golden-fixture, streaming, and interop tests. |
| `chacha20poly1305` (RustCrypto) | Default 256-bit AEAD and outer Cascaded layer | Third-party security audit completed (NCC Group, 2020). Recommended default cipher. |
| `aes` (RustCrypto) | Underlying AES block primitive | Third-party security audit completed (NCC Group, 2020). |
| `aes-gcm-siv` (RustCrypto) | Optional RFC 8452 AEAD and inner Cascaded layer | **Not independently audited** as a standalone crate by a third party. Users preferring an audited cipher implementation should use the default `XChaCha20-Poly1305` suite. |
| `sharks` | Shamir's Secret Sharing over $GF(2^8)$ | **Community crate; not independently audited.** Used solely for splitting and reconstructing random symmetric master keys. |
| `hkdf`, `hmac`, `sha2`, `zeroize` (RustCrypto) | Header subkey derivation, header MAC, manifest checksums, best-effort zeroization | Widely deployed RustCrypto crates; zeroization remains subject to compiler and OS limits. |

---

## Filesystem, Memory, and Lifecycle Defenses

### 1. Symlink, Reparse-Point, and TOCTOU Protections (`fs_guard.rs`)
* Source directories, output directories, and Hygiene target directories reject symbolic links and NTFS reparse points/junctions via `symlink_metadata`.
* Splitting rejects output paths equal to or nested inside the canonicalized source directory tree.
* Regular files and directories inside a source tree are opened without following links (`O_NOFOLLOW` on Linux/macOS; `FILE_FLAG_OPEN_REPARSE_POINT` and `FILE_FLAG_BACKUP_SEMANTICS` on Windows) and checked against pre-open metadata (`dev`/`ino` on Unix; `FILE_ATTRIBUTE_REPARSE_POINT`, timestamps, and size on Windows) to detect concurrent file or directory swaps.
* During `verify`, every TAR entry header is inspected to reject empty paths, parent-directory traversal (`..`), root/prefix paths, and non-regular/non-directory entries (such as injected symlinks or device nodes).

### 2. Transactional Output & Staged Restoration
* **Split:** Writes encrypted output to hidden `.ombracrux-*.partial` files in the destination folder, flushes and `sync_all()`s every file handle, and publishes via `persist_noclobber` (never overwriting existing files). If publication fails partway through, previously published shares from that run are rolled back.
* **Restore:** Unpacks into a unique hidden `.ombracrx-restore-<32-hex>.tmp` staging directory inside the chosen destination (`0700` permissions on Unix; inherited destination ACLs on Windows). Only after the entire TAR stream and final closure record authenticate cleanly is the staging directory atomically renamed to `Ombracrux-Restored-<32-hex>`.
* **Classified Failover:** `RestoreError` distinguishes payload/archive corruption (`PayloadOrArchive`) from destination filesystem failures (`Destination`, such as read-only permissions or full disk) and user cancellation (`Cancelled`). Failover retries the next share only on payload/archive errors; destination errors and cancellations abort immediately and remove the staging directory.

### 3. Cooperative Cancellation & Workspace Hygiene
* **GUI:** An RAII `OperationControl` / `OperationLease` lock prevents concurrent jobs and eliminates cancel-vs-start races when the user clicks **Cancel**.
* **CLI:** A `Ctrl+C` (`SIGINT`) handler sets the shared `AtomicBool` cancel token, halts archiving/AEAD/verification/restoration loops cleanly, removes temporary `.partial` or `.tmp` artifacts, and exits with code `130`.
* **Hygiene (`hygiene.rs`):** Scans and removes only direct-child files matching `.ombracrux-*.partial` and direct-child directories matching `.ombracrx-restore-*.tmp`. It skips symbolic links/reparse points and never modifies completed `.ombracrx` shares, recovery manifests, or user files.

### 4. Secret Memory Handling
* Generated and reconstructed master keys, intermediate Shamir buffers, and derived `HKDF-SHA256` header subkeys are wrapped in `zeroize::Zeroizing` to clear heap buffers on drop.
* This is a best-effort user-space defense and cannot guarantee erasure of copies residing in CPU registers/caches, OS kernel buffers, or unencrypted swap space.

---

## Explicit Non-Goals & Out-of-Scope Threats

* **Compromised Host OS:** Ombracrux assumes a trusted local machine during execution. It cannot protect plaintext or keys against kernel rootkits, privileged malware, keyloggers, or live memory scraping.
* **Physical Flash / SSD Erasure:** Staging cleanup and Workspace Hygiene use standard OS unlinking (`remove_file` / symlink-safe recursive `remove_dir`). They do not guarantee physical block erasure on wear-leveled SSDs, NVMe drives, or USB flash media.
* **Untrusted Concurrent Local Writers:** While `fs_guard` performs no-follow opens and identity checks, Ombracrux assumes the source directory is not actively modified by hostile local processes while a split is running.
* **Recovery Below Threshold or Total Payload Loss:** There is no escrow key or bypass. If fewer than $T$ shares survive, or if every surviving share's encrypted payload is damaged, recovery is impossible.
* **Manifest-Only Authenticity:** `.manifest.json` and `.recovery-card.html` provide unkeyed `SHA-256` checksums for convenience against accidental bit-rot; they are not cryptographic signatures. Always rely on `verify` or `restore` for authoritative authentication.