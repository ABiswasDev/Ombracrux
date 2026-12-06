# Ombracrux CLI Quickstart Guide

`ombracrux-cli` is the headless command-line interface for the **Ombracrux** passwordless Shamir threshold archive engine. It shares the exact same `ombracrux-core` cryptographic engine, multi-cipher binary wire format, unified TAR policy, filesystem guards, shared output transactions, durability syncing, and cross-process Workspace Hygiene logic as the Ombracrux desktop application.

Shares created with `ombracrux-cli` and the Ombracrux Desktop GUI use the same v5 binary wire format and are fully interoperable in both directions.

## 1. Operational Facts & Boundaries (Read Before Use)

Before putting Ombracrux into cold-storage workflows, understand how the engine actually works:

* **Passwordless Threshold Security (**$T$**-of-**$N$**):** Ombracrux does not use passwords or passphrases. It generates a fresh CSPRNG master key per vault (`256-bit` or `512-bit`), splits the key across $N$ shares using Shamir's Secret Sharing over $\text{GF}(2^8)$ (`blahaj` with zeroization), and clears the master key in memory upon completion.

  * Anyone who obtains $T$ **or more shares** from the same bundle can reconstruct the key and decrypt the vault.

  * Losing more than $N - T$ **shares** makes the vault **mathematically and permanently unrecoverable**.

* **Full Payload Replication (**$N \times$ **Storage):** Each `.ombracrx` share contains its own authenticated header, its unique Shamir key fragment, and a complete AEAD-encrypted copy of the archive payload. Creating $N$ shares requires roughly $N \times \text{source folder size}$ of free disk space in the output directory. This design enables **automatic payload failover** during restoration if one or more share files suffer bit rot or media corruption.

* **No Compression & Streaming Memory Behavior:** Source directories are streamed as uncompressed TAR archives directly through a bounded in-memory channel with zeroized plaintext buffers (no plaintext `.tar` file is ever written to disk). Expect encrypted share sizes to be slightly larger than the raw folder size due to TAR headers and per-chunk AEAD framing. *(Payload buffers and durability sync batches are bounded, while TAR path-validation bookkeeping scales with the number of archived files and folders.)*

* **Strict Symlink, Portability, Special File & Mutation Checks:** Source directories cannot contain symbolic links, Windows NTFS junctions/reparse points, FIFOs, sockets, or device files. Ombracrux also enforces cross-platform portable archive paths during preflight, verify, and restore—rejecting Windows-reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), invalid Windows filename characters (`<`, `>`, `:`, `"`, `\`, `|`, `?`, `*`), control characters, and path segments ending in spaces or dots, even when the archive is created on Linux. Source files are verified on open (TOCTOU checks) and checked before and after reading (size, timestamps, and handle-backed identity on Unix and Windows; falling back to metadata comparison on Windows virtual/network filesystems that do not expose stable file indices) to catch mid-read truncation, extension, modification, or atomic replacement. Close programs writing to the source folder before splitting. Any root-level internal `.ombracrux-hygiene.lock` file from a prior Ombracrux run is automatically excluded from scans and archives (nested user files with the same name are preserved).

* **No Overwriting & Checked-Rename Fallback:** `split` and `manifest` refuse to overwrite any existing `.ombracrx`, `.manifest.json`, or `.recovery-card.html` files. `restore` always unpacks into a brand-new `Ombracrux-Restored-<32-hex>` folder inside `--output` using kernel-atomic no-clobber publication where supported. On filesystems that do not support atomic no-replace publication (such as FAT32, exFAT, or FUSE), Ombracrux uses a checked-rename fallback that checks the destination before renaming but does not provide the same atomic no-clobber guarantee against a concurrent writer; `ombracrux-cli` reports when this fallback is used.

* **Current Wire Format Only:** Older legacy share formats are explicitly rejected to prevent silent downgrade.

* **Host Trust Boundary:** Ombracrux protects archives at rest across separated storage locations. It does **not** protect against malware or root-level adversaries on the host machine running `split` or `restore`, OS swap/hibernation paging, or physical flash/SSD wear-leveling retaining unlinked temporary blocks.

## 2. Installation & Verification

### Option A: Prebuilt Release Binary

Download the archive matching your platform from the [GitHub Releases page](https://github.com/ABiswasDev/Ombracrux/releases) along with its `.sha256` checksum file (replace `<version>` with the downloaded release tag):

```bash
# Linux (x86_64)
sha256sum -c ombracrux-cli-<version>-linux-x86_64.tar.gz.sha256
gh attestation verify ombracrux-cli-<version>-linux-x86_64.tar.gz --repo ABiswasDev/Ombracrux
tar -xzf ombracrux-cli-<version>-linux-x86_64.tar.gz
chmod +x ombracrux-cli
./ombracrux-cli --version
```

```bash
# macOS (Apple Silicon)
shasum -a 256 -c ombracrux-cli-<version>-macos-aarch64.tar.gz.sha256
gh attestation verify ombracrux-cli-<version>-macos-aarch64.tar.gz --repo ABiswasDev/Ombracrux
tar -xzf ombracrux-cli-<version>-macos-aarch64.tar.gz
chmod +x ombracrux-cli
./ombracrux-cli --version
```

```powershell
# Windows (PowerShell)
Get-FileHash .\ombracrux-cli-<version>-windows-x86_64.zip -Algorithm SHA256
# Compare output against ombracrux-cli-<version>-windows-x86_64.zip.sha256
gh attestation verify .\ombracrux-cli-<version>-windows-x86_64.zip --repo ABiswasDev/Ombracrux
Expand-Archive .\ombracrux-cli-<version>-windows-x86_64.zip -DestinationPath .\ombracrux-cli
.\ombracrux-cli\ombracrux-cli.exe --version
```

### Option B: Build from Source (Rust Workspace)

```bash
git clone https://github.com/ABiswasDev/Ombracrux.git
cd Ombracrux
cargo build --release -p ombracrux-cli
./target/release/ombracrux-cli --help
```

## 3. Cipher Suites

All cipher suites stream 1 MiB (`1,048,576` B) chunks across CPU cores in parallel batches, authenticate headers via 32-byte HMAC-SHA256, bind 41-byte per-chunk AAD, and terminate with an authenticated EOF record.

| CLI Flag (`-c` / `--cipher`) | Full Wire Code | Master Key | Header Size | Per-Chunk Overhead | Notes |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `xchacha20` *(Default)* | `xchacha20-poly1305` | 256-bit | 113 B | 20 B | Constant-time software AEAD with 192-bit extended nonce. Fast on all CPUs including hardware without AES-NI. |
| `aes256gcmsiv` | `aes-256-gcm-siv` | 256-bit | 113 B | 20 B | RFC 8452 AES-256-GCM-SIV providing nonce-misuse resistance and hardware AES acceleration where available. |
| `cascaded` | `cascaded-xchacha20-aes256-gcm-siv` | 512-bit combined | 145 B | 36 B | 512-bit combined master key split into independent 256-bit keys for inner `AES-256-GCM-SIV` wrapped inside outer `XChaCha20-Poly1305`. Highest defense-in-depth margin; ~2x CPU cost. |

## 4. Command Reference & Examples

### 4.1 `split` - Encrypt & Split a Directory into Threshold Shares

```bash
ombracrux-cli split \
  --input /path/to/source_folder \
  --output /path/to/share_output \
  --name ColdVault_2026 \
  --threshold 3 \
  --shares 5 \
  --cipher cascaded \
  --manifest
```

**Options:**

* `-i, --input <DIR>`: Existing source directory (cannot be a symlink or contain symlinks or non-portable Windows filenames).

* `-o, --output <DIR>`: Existing destination directory **outside** the source directory tree.

* `-n, --name <NAME>`: Filename prefix (default: `Ombracrux_Vault`). Allowed characters: ASCII letters, digits, `_`, `-`.

* `-t, --threshold <T>`: Minimum shares needed to recover ($1 \le T \le N$). Avoid $T=1$ unless you want pure redundancy with zero threshold confidentiality.

* `-s, --shares <N>`: Total shares to generate ($2 \le N \le 255$).

* `-c, --cipher <SUITE>`: `xchacha20` (default), `aes256gcmsiv`, or `cascaded`.

* `--manifest`: Also writes `<name>.manifest.json` (SHA-256 checksums, bundle metadata, zero source paths) and `<name>.recovery-card.html` (offline printable recovery guide).

**Output Artifacts:**

* `<name>.part1.ombracrx` through `<name>.partN.ombracrx`

* *(with `--manifest`)* `<name>.manifest.json` and `<name>.recovery-card.html`

**Durability, Locking & Cancellation:**
`split` holds a shared directory lock (`.ombracrux-hygiene.lock`) on `--output` for the entire operation (automatically unlinked when the last holder exits) so concurrent `clean` runs cannot disturb active temporary files. Shares are written via the shared `ShareOutputTransaction` to hidden `.ombracrux-*.partial` files, flushed and `sync_all()`'d to disk, and published individually via `persist_noclobber` (rolling back previously published shares where possible on a handled commit failure; multi-share publication is not a single atomic filesystem transaction), followed by parent directory metadata syncing. If parent-directory sync is unsupported by the platform/filesystem (for example, on Windows), `ombracrux-cli` prints an informational durability `Note:` to `stderr`; actual sync I/O errors print a `Warning:` while preserving published shares. Pressing `Ctrl+C` triggers cooperative cancellation, deletes all `.partial` files, rolls back any uncommitted state, and exits with code `130`.

### 4.2 `inspect` - Check Share Headers & Bundle Compatibility

Reads only the fixed-size binary headers (instant, even on multi-gigabyte shares) to verify that all selected files belong to the same bundle, share the same cipher suite, have no duplicate share indices, and meet threshold $T$.

```bash
# Human-readable inspection
ombracrux-cli inspect /mnt/usb1/ColdVault_2026.part1.ombracrx \
                      /mnt/usb2/ColdVault_2026.part3.ombracrx \
                      /mnt/usb3/ColdVault_2026.part5.ombracrx

# Machine-readable JSON output for scripts/automation
ombracrux-cli inspect --json /path/to/shares/*.ombracrx
```

*Note:* `inspect` parses header structure and checks bundle consistency without reconstructing the master key. To cryptographically authenticate headers and every encrypted payload byte, run `verify`.

### 4.3 `verify` - In-Memory Dry-Run Cryptographic Audit (Zero Disk Writes)

Reconstructs the master key in memory, verifies every share's HMAC-SHA256 header tag, decrypts **every provided share's full payload stream in RAM**, enforces the shared `TarPolicyValidator` (rejecting path traversal, duplicate normalized paths, non-portable Windows filenames, symlinks, or special TAR entries), and verifies the authenticated EOF record without writing a single byte of plaintext to disk.

```bash
ombracrux-cli verify \
  /mnt/usb1/ColdVault_2026.part1.ombracrx \
  /mnt/usb2/ColdVault_2026.part3.ombracrx \
  /mnt/usb3/ColdVault_2026.part5.ombracrx
```

* Requires at least $T$ valid shares from the same bundle.

* Pass all $N$ shares if you want to audit every copy before distributing them to cold storage.

* Exits with code `0` only if **every** passed share is 100% cryptographically intact.

### 4.4 `restore` - Reconstruct & Unpack with Durable Staging & Automatic Failover

Reconstructs the master key from the provided shares, authenticates all headers, acquires a shared directory coordination lock (`.ombracrux-hygiene.lock`) on `--output`, decrypts and unpacks the archive into a private hidden staging directory (`.ombracrx-restore-<32-hex>.tmp`, `0o700` on Unix) under the unified TAR policy, validates the final authenticated EOF tag, syncs restored files (in parallel batches of 256) and staged directories bottom-up to disk, publishes the staging folder to `Ombracrux-Restored-<32-hex>` via atomic no-clobber publication where supported by the filesystem, and flushes parent directory metadata.

```bash
ombracrux-cli restore \
  --output /path/to/recovery_root \
  /mnt/usb1/ColdVault_2026.part1.ombracrx \
  /mnt/usb2/ColdVault_2026.part3.ombracrx \
  /mnt/usb3/ColdVault_2026.part5.ombracrx
```

**Automatic Payload Failover & Durability Behavior:**

* If Share #1's header is valid (contributing to key reconstruction) but its encrypted payload is damaged or truncated, `ombracrux-cli` deletes the partial `.tmp` staging directory and automatically retries unpacking from Share #2 (and so on across all provided shares). Because all supplied headers are authenticated before payload decryption begins, a share with a corrupted header or Shamir fragment will stop recovery early; remove the damaged share and retry with $T$ intact shares.

* If restoration fails due to a **destination error** (permission denied, disk full, read-only filesystem) or `Ctrl+C` cancellation, `ombracrux-cli` removes the staging directory and aborts immediately without pointless retries.

* When publication succeeds, `ombracrux-cli` prints the restored folder path and reports any unconfirmed durability or checked-rename fallback explicitly on `stderr` (`Note:` if the platform/filesystem marked directory or read-only file sync unsupported/skipped or used the checked-rename fallback, or `Warning:` if a sync I/O error occurred) rather than reporting a failed recovery.

### 4.5 `manifest` - Generate Recovery Manifest & Printable Card Later

If you ran `split` without `--manifest`, you can generate the SHA-256 manifest and printable HTML recovery card afterward from the completed shares. `manifest` acquires a shared directory Hygiene lock (`.ombracrux-hygiene.lock`) on `--output`, writes to synced `.ombracrux-meta-*.partial` staging files, publishes via no-clobber hard-link (falling back to `publish_noclobber` on filesystems without hard-link support, reporting if `CheckedRenameFallback` is used), and reports parent directory durability on `stderr`.

```bash
ombracrux-cli manifest \
  --output /path/to/recovery_docs \
  --name ColdVault_2026 \
  /path/to/shares/ColdVault_2026.part*.ombracrx
```

### 4.6 `clean` - Cross-Process Workspace Hygiene for Crash Artifacts & Stale Lock Files

If a system loses power or is forcefully terminated (`SIGKILL`) mid-operation, hidden temporary files (`.ombracrux-*.partial`), restore staging folders (`.ombracrx-restore-*.tmp`), or a stale `.ombracrux-hygiene.lock` file may remain on disk. `clean` acquires a non-blocking exclusive lock on `.ombracrux-hygiene.lock`, skips the directory if any GUI or CLI Ombracrux operation is actively running there, and otherwise re-enumerates and removes **only** those verified Ombracrux temporary patterns (removing a stale `.ombracrux-hygiene.lock` only after safely releasing its exclusive guard) while skipping symlinks and never touching completed `.ombracrx` shares, manifests, or user files.

```bash
# Preview orphaned artifacts and stale lock files without deleting anything
ombracrux-cli clean --dir /path/to/output_or_usb --dry-run

# Remove orphaned temporary artifacts and stale lock files
ombracrux-cli clean --dir /path/to/output_or_usb
```

*Honest limitation:* `clean` performs standard OS unlinking (`remove_file` / `remove_dir`). On SSDs, NVMe drives, USB flash sticks, and copy-on-write filesystems, OS deletion does not guarantee physical flash block erasure.

## 5. Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Operation completed successfully and passed all cryptographic checks. |
| `1` | Validation, I/O, threshold, header authentication, or payload integrity failure. |
| `130` | Operation cancelled via `Ctrl+C` (`SIGINT`). Temporary `.partial` / `.tmp` artifacts were cleaned up. |

## 6. Standard Operating Procedures (SOP)

### SOP A: Cold-Storage Vault Creation & Distribution

1. **Stage on trusted local storage first:** Split your source directory onto a fast local drive rather than directly onto a slow USB stick when creating many shares (avoids prolonged `fsync` stalls and simplifies verification).

2. **Choose threshold parameters deliberately:**

   * Personal high-reliability backup: **2-of-3** (tolerates 1 lost/corrupted drive; any 2 recover).

   * Multi-location / estate cold storage: **3-of-5** (tolerates 2 lost/corrupted drives; no single site or thief with 2 drives can decrypt).

3. **Create shares with manifest enabled:**

   ```bash
   ombracrux-cli split -i ./sensitive_docs -o ./staging_out -n Estate2026 -t 3 -s 5 -c cascaded --manifest
   ```

4. **Run an immediate dry-run audit across ALL** $N$ **shares before moving them:**

   ```bash
   ombracrux-cli verify ./staging_out/Estate2026.part*.ombracrx
   ```

5. **Copy each share to its own physically separated medium** (different USB drives, optical discs, or geographically separated hosts). Verify the SHA-256 hash of each copied share on the target media against `Estate2026.manifest.json`:

   ```bash
   sha256sum /mnt/usb1/Estate2026.part1.ombracrx
   ```

6. **Print `Estate2026.recovery-card.html`** offline and record the physical storage locations of each numbered share.

7. **Clean up staging copies** once all target drives are checksum-verified and safely ejected (`sync` / Safe Eject).

### SOP B: Periodic Bit-Rot Audit (Recommended Every 6 to 12 Months)

1. Gather at least $T$ shares (or all available shares).

2. Run `ombracrux-cli verify <share_1> <share_2> ...` to authenticate every byte in RAM with zero plaintext written to disk.

3. If a single share fails verification while at least $T$ intact shares remain, restore the vault on an offline machine and generate a fresh set of shares (rotating the master key and bundle ID) onto healthy media.

### SOP C: Bit-for-Bit Post-Restore Verification (Optional Drill)

When testing your backup workflow before trusting it with critical data:

```bash
ombracrux-cli restore -o ./restore_test ./staging_out/Estate2026.part1.ombracrx \
                                        ./staging_out/Estate2026.part3.ombracrx \
                                        ./staging_out/Estate2026.part5.ombracrx
diff -rq ./sensitive_docs ./restore_test/Ombracrux-Restored-*
```

Empty output from `diff -rq` confirms 100% bit-for-bit identical recovery.

## 7. Best Practices & Troubleshooting

* **Never store** $T$ **or more shares in the same physical location or cloud account.** Threshold security collapses if an adversary or fire can reach $T$ shares at once.

* **Keep extra shares available during recovery.** If your threshold is 3-of-5 and you have 4 intact-header shares on hand, pass all 4 to `restore` so automatic failover has a spare intact payload if one drive has bad sectors.

* **Choose your cipher intentionally:** Use `xchacha20` for general speed and portability, `aes256gcmsiv` for RFC 8452 nonce-misuse resistance, and `cascaded` when you want a 512-bit combined master key across two unrelated cipher families.

| Common Error | Cause | Resolution |
| :--- | :--- | :--- |
| `Symlinks are not currently supported in source directories` | Source tree contains a symlink or Windows NTFS junction. | Remove or replace the symlink with a regular file/directory before splitting. |
| `Windows reserved device name` / invalid filename character / trailing space or dot | A file or folder inside `--input` uses a name that cannot be restored safely on Windows (e.g., `CON.txt`, `a:b`, or trailing `.`). | Rename the offending file or folder to a cross-platform portable name before splitting. |
| `Source file modified during archiving` | A file inside `--input` changed size, timestamps, or identity while being read. | Close apps writing to `--input` and re-run `split`. |
| `Unsafe output location: choose a directory outside the source directory tree` | `--output` is equal to or inside `--input`. | Point `--output` to a sibling or separate directory. |
| `Output already exists. Nothing was overwritten` | Target `.ombracrx` or manifest file already exists. | Choose a new `--name` or an empty `--output` directory. |
| `Insufficient disk space on destination drive` | Destination has less free space than $N \times \text{estimated share size}$. | Free up space, reduce `--shares`, or write to a larger drive. |
| `Share mismatch: selected files do not belong to the same bundle` | Mixed shares from two different split runs. | Run `ombracrux-cli inspect` on individual files and match by `Bundle ID`. |
| `Skipped cleanup: directory is currently in use` | Another Ombracrux CLI or GUI job holds `.ombracrux-hygiene.lock` on `--dir`. | Wait for the active job to finish, then re-run `clean`. |
| `Unsupported share format version` | Attempting to open an older legacy share format. | Use the matching legacy release to restore, then re-split with the latest Ombracrux release. |