<p align="center">
  <img src="images/banner.png" alt="Ombracrux: Passwordless Shamir Threshold Folder Encryption for Windows, macOS, and Linux" width="800">
</p>

<h1 align="center">OMBRACRUX: Passwordless Threshold Folder Encryption (GUI + CLI)</h1>

<p align="center">
  <strong>Offline, Local-First Passwordless Threshold Backups &amp; Cold Storage via Shamir's Secret Sharing</strong><br>
  <em>Split and encrypt sensitive folders across multiple drives with no password—Lord Voldemort style.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/PLATFORM-WINDOWS%20%7C%20MACOS%20%7C%20LINUX-101622?style=for-the-badge" alt="Platform">
  <img src="https://img.shields.io/badge/CRYPTO-MULTI--CIPHER%20AEAD-0f172a?style=for-the-badge" alt="Multi-Cipher AEAD">
  <a href="LICENSE"><img src="https://img.shields.io/badge/LICENSE-POLYFORM%20NONCOMMERCIAL%201.0.0-10b981?style=for-the-badge" alt="License"></a>
</p>

<p align="center">
  <a href="https://github.com/ABiswasDev/Ombracrux/releases/">Download Latest Release</a> &middot;
  <a href="docs/QUICKSTART_GUI.md">Desktop GUI Quickstart</a> &middot;
  <a href="docs/QUICKSTART_CLI.md">Headless CLI Quickstart</a> &middot;
  <a href="SECURITY.md">Security Policy &amp; Wire Spec</a>
</p>

---

## What Problem Does Ombracrux Solve?

Standard encryption tools force a single point of failure: if you forget your password, lose your keyfile, or a single backup drive dies, your files are gone forever. If you write the password down or store everything in one cloud drive, a single breach exposes everything.

**Ombracrux** encrypts a folder with no password and splits the recovery key across multiple encrypted backup files (called **shares**). You pick the rules, such as **3-of-5**:

* Store 5 encrypted `.ombracrx` share files in 5 different places (USB drives, external HDDs, family members, safe deposit boxes, or separate cloud accounts).
* **Any 3 shares** unlock and restore your original folder intact.
* **Fewer than $T$ stolen shares** cannot reconstruct the master key or decrypt your files (share headers and approximate encrypted archive size remain observable).
* **Up to 2 lost or corrupted drives** will not stop you from recovering everything.

Available as both a **cross-platform Desktop App** (Windows, macOS, Linux) and a **standalone CLI** (`ombracrux-cli`), built on an offline, local-first Rust engine with zero trust required in individual drives, cloud providers, or custodians (no cloud accounts or telemetry).

<p align="center">
  <img src="images/screenshot.png" alt="Ombracrux desktop app encrypting and splitting a folder into Shamir threshold backup shares" width="100%">
</p>

---

## Real-World Use Cases

| Who It Is For | Practical Scenario | Recommended Setup |
| :--- | :--- | :--- |
| **Family & Digital Inheritance** | Leave legal documents, deeds, medical records, or recovery codes so loved ones can unlock them together without giving any single person access today. | **2-of-3** or **3-of-5** (give shares to spouse, sibling, lawyer, and home safe) |
| **Personal Cold-Storage Backups** | Protect tax archives, passports, family photos, and private records across separate drives without risking a forgotten passphrase years later. | **2-of-3** (home SSD + fireproof safe USB + trusted relative's house) |
| **Crypto Seed & Key Cold Backups** | Store hardware wallet recovery files, PGP keys, or SSH backups across multiple physical locations so no single theft compromises your keys. | **3-of-5** with **512-bit Cascaded** cipher + printable recovery card |
| **Journalists, Researchers & Legal Teams** | Archive sensitive source material or case folders locally so no single custodian can unilaterally decrypt the archive. | **3-of-5** or **4-of-7** across separate custodians |
| **Sysadmins & Homelab Automation** | Script offline, passwordless server config and vault backups with automated `verify` bit-rot checks via cron or CI. | `ombracrux-cli split` + periodic `ombracrux-cli verify` |

---

## How to Use It in 4 Simple Steps

1. **Pick a folder** you want to protect (documents, photos, keys, or project archives).
2. **Choose your split rule**, such as **3-of-5** (5 total share files, any 3 needed to unlock).
3. **Save each `.ombracrx` share to a separate place** (for example: USB #1 at home, USB #2 at work, USB #3 with family, plus offline drives). Keep the optional printable **Recovery Card** to remember where each share is stored.
4. **Recover anytime without a password:** Select any 3 shares in the Ombracrux Desktop App (or pass them to `ombracrux-cli restore`) to unpack your exact original folder. Run **Verify Shares** once a year to check drive health without writing plaintext to disk.

> **Looking for a Horcrux GUI alternative?** Ombracrux builds on the same Shamir threshold concept with a full cross-platform desktop interface, multi-cipher AEAD (`XChaCha20-Poly1305`, `AES-256-GCM-SIV`, and 512-bit Cascaded), dry-run RAM verification, automatic corrupted-share failover, and printable recovery cards.

---

## Download & Release Status

Download pre-built desktop installers and standalone CLI archives (with `.sha256` checksum files and GitHub SLSA build provenance attestations) from the **[GitHub Releases Page](https://github.com/ABiswasDev/Ombracrux/releases)**:

* **Desktop GUI Installers:**
  * **Linux:** `.deb`, `.rpm`, or `.AppImage`
  * **Windows:** `.msi` or `.exe` installer (64-bit)
  * **macOS:** `.dmg` disk image (Apple Silicon `aarch64`)
* **Standalone Headless CLI (`ombracrux-cli`):**
  * **Linux (x86_64):** `.tar.gz` + `.sha256`
  * **Windows (x86_64):** `.zip` + `.sha256`
  * **macOS (Apple Silicon `aarch64` & Intel `x86_64`):** `.tar.gz` + `.sha256`

Verify downloaded release binaries with both `.sha256` checksums and GitHub's SLSA provenance attestation:

```bash
gh attestation verify <downloaded-artifact> --repo ABiswasDev/Ombracrux
```

> **Release Note:** Active development happens on the `main` branch. If new features or hardening updates have been merged after the latest tagged release, build from `main` or wait for the next tagged release asset.

### Release Channels: Stable vs. Testing

* **Stable Releases (`vX.Y.Z` / `cli-vX.Y.Z`):** Standard tagged releases (such as `v0.4.3` and `cli-v0.4.3`) have passed the full 3-OS CI security, interop, and golden-fixture suite. Use the latest stable release from [GitHub Releases](https://github.com/ABiswasDev/Ombracrux/releases) for real backups and cold-storage archives.
* **Testing & Pre-Release Builds (`-beta`, `-rc`, or `main`):** Tags containing `-beta` or `-rc` (published as GitHub Pre-releases) and untagged builds compiled from `main` contain in-progress hardening or UI changes. Use these only for testing on sample data, not for long-term archival.
* **Vault Compatibility:** Stable releases on wire format revision 5 maintain forward read compatibility so vaults created with `v0.4.3` remain verifiable and restorable in future versions.

---

## Technical Overview & Features

**Ombracrux** is an offline, cross-platform desktop application and standalone headless CLI built with **Rust** and **Tauri**. It combines **Shamir's Secret Sharing ($T$-of-$N$)** over $GF(2^8)$ with parallel, chunk-indexed authenticated streaming encryption to split a directory into distributed cryptographic share files (`.ombracrx`).

Both the **Tauri Desktop GUI** (`ombracrux`) and the **Headless CLI** (`ombracrux-cli`) share the exact same `ombracrux-core` Rust engine and produce 100% interchangeable v5 share files.

* **Multi-Cipher Wire Format:** Choose between `XChaCha20-Poly1305` (256-bit default), `AES-256-GCM-SIV` (256-bit RFC 8452 nonce-misuse-resistant AEAD), or `XChaCha20-Poly1305 (AES-256-GCM-SIV)` (512-bit combined master key across two independent 256-bit AEAD layers).
* **Parallel Streaming Payload Pipeline:** Source directories are packaged on the fly through a bounded in-memory TAR channel and encrypted or verified across CPU cores in ordered batches (up to 8 MiB per batch) via `rayon`, writing encrypted shares without creating an unencrypted temporary archive file on disk. Plaintext chunk buffers are zeroized on drop. *(Note: payload buffers are strictly bounded, while TAR path-validation bookkeeping and directory tracking scale with the number of filesystem entries.)*
* **Shared Cryptographic Engine and GUI/CLI Interoperability:** Run interactive workflows in the desktop app or automate cold-storage backups, verification audits, and restores with `ombracrux-cli` (`split`, `inspect`, `verify`, `restore`, `manifest`, `clean`). Both interfaces link against `ombracrux-core` and produce 100% interchangeable v5 `.ombracrx` shares.
* **Preflight Storage Estimator & Capacity Check:** The preflight scanner performs a single-pass directory scan to calculate TAR framing, per-share size, and total storage requirements, while checking destination drive free space. Configuration changes recalculate estimates in memory without rescanning, and the split operation performs a fresh validation scan before archiving.
* **Authenticated Share Headers & Redacted Debugging:** Every share header (including cipher suite, bundle ID, threshold parameters, share index, nonce prefix, and `blahaj` Shamir key fragment) is authenticated via `HMAC-SHA256` using a subkey derived through `HKDF-SHA256`. `ShareHeader`'s `Debug` formatter redacts raw Shamir bytes so fragments cannot leak into logs.
* **Chunk-Indexed AEAD & Truncation Defense:** Payload streams are encrypted in 1 MiB frames bound to deterministic chunk nonces, a 41-byte Associated Data (AAD) structure, and a mandatory authenticated final closure record. Truncated streams and trailing bytes are rejected.
* **Unified TAR Policy, Cross-Platform Path Portability & Source Mutation Checks:** Both `verify` and `restore` share a single `TarPolicyValidator` that enforces regular files and directories only, rejects traversal/absolute paths and duplicate normalized entries, and blocks symlinks or special nodes. Ombracrux enforces cross-platform portable archive paths during preflight and restoration, rejecting Windows-reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), invalid Windows filename characters (`<`, `>`, `:`, `"`, `\`, `|`, `?`, `*`), control characters, and path segments ending in spaces or dots, even when the archive is created on Linux. *(Note: normalized-path duplicate tracking is currently case-sensitive; filenames differing only by case can still collide on case-insensitive filesystems.)* During `split`, source files are verified before and after reading using size, timestamps, and handle-backed file identity (`dev`/`ino` on Unix; volume serial and 64-bit file index via `same-file` with metadata fallback on Windows) to detect concurrent mutation or replacement mid-archive.
* **Recovery Manifest & Printable HTML Card:** Optionally exports `<VaultName>.manifest.json` and a printable `<VaultName>.recovery-card.html` sheet containing share filenames, byte sizes, `SHA-256` checksums, and threshold metadata while omitting secret keys, Shamir fragments, and source paths.
* **Share Set Inspection & Zero-Write Dry-Run Verification:** Inspects selected shares for bundle compatibility and threshold readiness, and verifies every encrypted chunk and TAR entry completely in RAM (`Verify Shares` / `ombracrux-cli verify`) without writing unpacked files to disk.
* **Staged Publication, Durability Reporting, Failover & No-Clobber Protection:** Share creation uses the shared `ShareOutputTransaction` (`transaction.rs`) to write hidden `.ombracrux-*.partial` files, request OS/filesystem flushes (`sync_all`), and publish each share atomically without overwriting existing outputs via `persist_noclobber` (rolling back previously published shares where possible on a handled commit failure; multi-share publication is not a single atomic filesystem transaction). Restoration unpacks into a private `.ombracrx-restore-*.tmp` directory (`0700` on Unix), syncs restored files in bounded parallel batches plus bottom-up directory `fsync`, publishes via `publish_noclobber`, and automatically fails over to another selected share if an earlier share's payload stream is damaged. On filesystems that do not support atomic no-replace publication (such as FAT32, exFAT, or FUSE mounts), Ombracrux uses a checked-rename fallback (`CheckedRenameFallback`); this fallback checks the destination before renaming but does not provide the same atomic no-clobber guarantee against a concurrent writer, and the application reports when this fallback is used. Explicit durability reporting distinguishes full synchronization (no notice), platform/filesystem-unsupported or skipped syncs (`Note:`), and actual post-publish sync I/O failures (`Warning:`).
* **Cooperative Cancellation, Window-Close Guard & Cross-Process Hygiene Locking:** Stop long operations mid-flight via the GUI **Cancel** button, closing the GUI window (which requests cooperative cancellation and waits briefly for cleanup before closing), or `Ctrl+C` in the CLI to trigger immediate temporary file cleanup. Active `split`, `restore`, and `manifest` operations hold a shared directory coordination lock (`.ombracrux-hygiene.lock`) that is automatically unlinked when the final holder exits. Concurrent **Hygiene** (`ombracrux-cli clean`) runs skip busy directories and only remove genuinely orphaned `.partial` files, `.tmp` staging folders, and stale `.ombracrux-hygiene.lock` files (removing a stale lock only after acquiring and safely releasing its exclusive guard). Root-level `.ombracrux-hygiene.lock` files are automatically excluded if you later archive a directory that previously hosted Ombracrux outputs.
* **Offline Execution:** Contains no telemetry, analytics, or application-initiated network requests.

---

## Cipher Suites

All three cipher suites use 1 MiB (`1,048,576` byte) plaintext chunks, `HMAC-SHA256` header authentication, and mandatory authenticated EOF records. Older legacy share formats are explicitly rejected to prevent silent downgrade.

| Cipher Suite | CLI Value | Master Key | Header Size | Per-Chunk Framing Overhead | Notes |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **XChaCha20-Poly1305** *(Default)* | `xchacha20` (`xchacha20-poly1305`) | 256-bit (32 B) | 113 B | 20 B (4 B len + 16 B tag) | Constant-time software AEAD with 192-bit extended nonce; recommended default. |
| **AES-256-GCM-SIV** | `aes256gcmsiv` (`aes-256-gcm-siv`) | 256-bit (32 B) | 113 B | 20 B (4 B len + 16 B tag) | RFC 8452 AES with nonce-misuse resistance and hardware acceleration where supported by the CPU. |
| **Cascaded XChaCha20 + AES-256-GCM-SIV** | `cascaded` (`cascaded-xchacha20-aes256-gcm-siv`) | 512-bit combined (64 B) | 145 B | 36 B (4 B len + 32 B tags) | 512-bit combined master key split into two independent 256-bit AEAD layers (inner `AES-256-GCM-SIV` + outer `XChaCha20-Poly1305`). |

> **Audit Transparency Note:** While RustCrypto's `chacha20poly1305` and `aes` crates have undergone third-party security audits, the RustCrypto `aes-gcm-siv` crate, the `blahaj` Shamir crate, and Ombracrux itself have not undergone independent third-party cryptographic audits. See [SECURITY.md](SECURITY.md) for the full audit boundary and binary wire specification.

---

## User Guide

For full step-by-step walkthroughs, operational checklists, and troubleshooting, read the dedicated guides:

* **[Desktop GUI Quickstart (`docs/QUICKSTART_GUI.md`)](docs/QUICKSTART_GUI.md)**
* **[Headless CLI Quickstart (`docs/QUICKSTART_CLI.md`)](docs/QUICKSTART_CLI.md)**

### Core Concepts in Plain English

* **Shares ($N$, Total Shares):** The total number of encrypted `.ombracrx` files Ombracrux creates from your folder (for example, `5` shares). Store each share on a separate physical device or location.
* **Threshold ($T$):** The minimum number of shares required to unlock and recover your folder (for example, `3` out of `5`).
  * Any $T$ compatible shares can reconstruct the master encryption key.
  * Fewer than $T$ shares reveal no information about the Shamir-split key material.
  * You can lose up to $N - T$ shares and still recover your data intact.
* **Vault Name:** A label using ASCII letters, digits, underscores (`_`), or hyphens (`-`) used to name generated share files, such as `Ombracrux_Vault.part1.ombracrx`.

#### Choosing a Threshold ($T$-of-$N$ Trade-Offs)

| Configuration | Shares You Can Lose ($N - T$) | Minimum Shares Needed ($T$) | Typical Use Case |
| :--- | :---: | :---: | :--- |
| **2-of-3** | 1 | 2 | Personal cold backup across 3 separate drives or locations |
| **3-of-5** | 2 | 3 | Balanced long-term archival across multiple physical sites |
| **4-of-7** | 3 | 4 | High-resilience archival distributed across multiple custodians |

*Note: Setting **Threshold ($T$) = 1** (`1-of-N`) provides redundancy against drive failure, but offers **no multi-share secrecy** because any single share can unlock the vault on its own.*

---

### Quick Desktop GUI Workflow

1. **Split Tab:** Select a source folder (symlinks, junctions, and non-portable Windows filenames are rejected), choose an output folder outside the source tree, confirm the Preflight storage banner, pick a vault name, cipher suite, and $(T, N)$ parameters, then click **Create Secure Shares**. Click **Cancel** at any time to abort safely and clean temporary `.partial` files.
2. **Restore Tab:** Select at least $T$ `.ombracrx` shares from the same bundle to inspect compatibility and cipher metadata.
   * Click **Verify Shares (Dry Run)** to authenticate all selected shares in RAM with zero disk writes.
   * Select a destination folder and click **Recover & Unpack** to restore into a unique `Ombracrux-Restored-<hex>` folder with automatic payload failover if an earlier share is damaged.
3. **Hygiene Modal:** Click **Hygiene** in the top bar to scan an output or recovery folder for orphaned `.ombracrux-*.partial` files, `.ombracrx-restore-*.tmp` staging folders, or stale `.ombracrux-hygiene.lock` files left behind after a power loss or crash, and clean them safely. Directories with an active Ombracrux operation are automatically skipped, and stale lock files are removed only after Hygiene safely acquires and releases its exclusive lock.

---

### Quick Headless CLI Reference (`ombracrux-cli`)

```bash
# 1. Split a folder into 5 shares (any 3 recover) using the default cipher + recovery kit
ombracrux-cli split \
  --input ./sensitive_docs \
  --output /mnt/usb_staging \
  --name Archive2026 \
  --threshold 3 \
  --shares 5 \
  --cipher xchacha20 \
  --manifest

# 2. Inspect share headers (add --json for machine-readable output)
ombracrux-cli inspect --json \
  /mnt/usb_staging/Archive2026.part1.ombracrx \
  /mnt/usb_staging/Archive2026.part3.ombracrx \
  /mnt/usb_staging/Archive2026.part5.ombracrx

# 3. Dry-run verify selected shares in memory (zero disk writes)
ombracrux-cli verify \
  /mnt/usb_staging/Archive2026.part1.ombracrx \
  /mnt/usb_staging/Archive2026.part3.ombracrx \
  /mnt/usb_staging/Archive2026.part5.ombracrx

# 4. Restore into a unique Ombracrux-Restored-<hex> folder (with automatic failover)
ombracrux-cli restore \
  --output ./recovered \
  /mnt/usb_staging/Archive2026.part1.ombracrx \
  /mnt/usb_staging/Archive2026.part3.ombracrx \
  /mnt/usb_staging/Archive2026.part5.ombracrx

# 5. Generate a SHA-256 manifest + printable HTML recovery card from existing shares
ombracrux-cli manifest \
  --output /mnt/usb_staging \
  --name Archive2026 \
  /mnt/usb_staging/Archive2026.part*.ombracrx

# 6. Scan or clean orphaned crash artifacts (.partial, .tmp, and stale .ombracrux-hygiene.lock)
ombracrux-cli clean --dir /mnt/usb_staging --dry-run
ombracrux-cli clean --dir /mnt/usb_staging
```

Pressing `Ctrl+C` during `split`, `verify`, or `restore` triggers cooperative cancellation, cleans up in-flight temporary files, and exits with status code `130`.

---

## Standard Operating Procedure (SOP)

### Best Practices (Do's)

1. **Freeze the Source Folder Before Splitting:** Close applications (databases, editors, virtual machines) that might modify or lock files inside the source folder while Ombracrux is scanning and archiving it.
2. **Use Balanced Thresholds (`2-of-3`, `3-of-5`, or `4-of-7`):** Ensure your vault survives both the compromise of a single drive and the physical failure of storage media.
3. **Enforce Physical and Geographic Separation:** Distribute each `.ombracrx` share to an independent storage medium and location so one fire, theft, or drive failure cannot affect multiple shares.
4. **Store the Recovery Card Separately:** Print `<VaultName>.recovery-card.html` or store `<VaultName>.manifest.json` offline, recording where each physical share is kept. Neither file contains keys, Shamir fragments, or source paths.
5. **Run Periodic Dry-Run Audits:** Every 6 to 12 months, gather at least $T$ shares and run **Verify Shares** (GUI) or `ombracrux-cli verify` (CLI) to detect silent media bit-rot without unpacking plaintext to disk.
6. **Provide Extra Shares With Intact Headers During Recovery:** If you have 4 intact-header shares for a `3-of-5` vault, pass all 4 so automatic payload failover can skip a share with damaged payload sectors. Because initial key reconstruction authenticates every supplied header first, a share with a corrupted header or Shamir fragment must be omitted before payload failover runs.
7. **Run Hygiene After Unexpected Power Loss:** If a system crash or hard power cut interrupts an operation, run **Hygiene** (GUI) or `ombracrux-cli clean --dry-run` followed by `clean` on the target directory.

### Practices to Avoid (Don'ts)

1. **Do NOT Store All Shares on the Same Drive or Cloud Account:** Putting all $N$ shares in one place defeats threshold security and creates a single point of failure.
2. **Do NOT Use `Threshold = 1` (`1-of-N`) for Confidentiality:** Any single share can unlock a `1-of-N` vault by itself.
3. **Do NOT Modify the Source Directory During an Active Split:** Concurrent file modifications or replacements trigger mutation/TOCTOU checks and abort the run.
4. **Do NOT Edit or Truncate `.ombracrx` Files:** Even a 1-bit modification invalidates `HMAC-SHA256` header authentication or chunk AEAD tags.
5. **Do NOT Treat the `SHA-256` Manifest as Cryptographic Proof of Authenticity:** Manifest checksums help spot accidental bit-rot against a known-good sheet. Always rely on `verify` or `restore` for cryptographic authentication.
6. **Do NOT Unpack Sensitive Vaults onto Untrusted or Shared Drives:** Restoration stages decrypted files on the destination filesystem before final publication; unpack only onto a trusted local volume with proper access controls.

---

## Origins & Design

Ombracrux is an independent implementation in **Rust** and **Tauri** inspired by the threshold-based file recovery concept demonstrated by [Horcrux](https://github.com/jesseduffield/horcrux) (created by Jesse Duffield).

While sharing the conceptual workflow of threshold secret recovery, Ombracrux uses its own modular Cargo workspace (`ombracrux-core`, `apps/cli`, and `src-tauri`) and adds:

1. **Unified Filesystem, TAR Policy & Hygiene Guards (`fs_guard/mod.rs`, `fs_guard/durability.rs`, `fs_guard/unix.rs`, `fs_guard/windows.rs`, `tar_policy.rs`, `hygiene.rs`):** Shared symlink/reparse-point rejection, Unix `O_NOFOLLOW` + `dev`/`ino` and Windows `FILE_FLAG_OPEN_REPARSE_POINT` + handle-backed identity verification, atomic no-clobber publication (`publish_noclobber`) with explicit `CheckedRenameFallback` reporting, `SyncStatus`/`DurabilityReport` batched tree durability syncing, shared TAR extraction/verification policy with cross-platform Windows path portability validation, and cross-process locked crash-artifact and stale lock-file cleanup (`.ombracrux-hygiene.lock`).
2. **Shared Output Transaction Management (`transaction.rs`):** Both desktop and CLI workflows use the same core `ShareOutputTransaction` implementation for temporary share creation, no-clobber publication, rollback after handled commit failures, and post-publication durability reporting.
3. **Multi-Cipher Streaming Engine (`format.rs`, `crypto.rs`, `shares.rs`, `verify.rs`, `restore.rs`):** `blahaj` zeroized Shamir splitting, per-share `HKDF-SHA256` + `HMAC-SHA256` header authentication, redacted header debugging, 41-byte chunk AAD, parallel ordered AEAD batching via `rayon`, and frozen golden test vectors locked in CI.
4. **Shared Cryptographic Engine & GUI/CLI Interoperability:** Shared `ombracrux-core` backend powering both the Tauri desktop app (`src-tauri` + modular React components) and the standalone `ombracrux-cli` binary with cooperative cancellation, preflight estimation, recovery kit export, dry-run verification, and classified failover.

---

## Threat Models Ombracrux Deals With

> **Operational Summary:** Successful recovery always requires **at least $T$ compatible shares with valid headers** AND **at least one intact encrypted payload stream** among the selected shares. Ombracrux is built for trusted local endpoints and has not undergone an independent third-party cryptographic audit.

### At-a-Glance Threat Model Matrix

| Threat / Scenario | Status | How Ombracrux Handles It |
| :--- | :---: | :--- |
| **Stolen USB drive, single cloud breach, or rogue custodian ($< T$ shares)** | **Protected** | Shamir threshold splitting prevents master key reconstruction and payload decryption from fewer than $T$ valid shares. |
| **Forgotten password or single lost keyfile** | **Protected** | Passwordless design removes memorization risk; any $T$ surviving shares recover the vault without a passphrase. |
| **Silent bit-rot, bad sectors, or lost drives (up to $N - T$)** | **Protected** | Full encrypted payload replication enables in-RAM `verify` audits and automatic payload failover across shares with valid headers. |
| **Share tampering, cross-vault splicing, truncation, or format downgrade** | **Protected** | Constant-time `HMAC-SHA256` header checks, 41-byte chunk AAD, authenticated EOF closure records, and strict rejection of legacy headers. |
| **Unencrypted temp TAR written during encryption** | **Protected** | `split` streams through a bounded in-memory channel with zeroized plaintext buffers; no plaintext `.tar` file touches disk. |
| **Malicious archive path traversal or symlink injection on restore** | **Protected** | Unified `TarPolicyValidator` blocks `..`, absolute paths, symlinks, hard links, device nodes, and duplicate normalized paths. |
| **Compromised host OS, keyloggers, rootkits, or live RAM scrapers** | **Out of Scope** | Assumes a trusted local OS during execution; user-space zeroization cannot clear kernel buffers, CPU caches, or unencrypted swap. |
| **Hiding share metadata (bundle ID, threshold, approximate archive size)** | **Out of Scope** | Share headers and total encrypted file size are observable to anyone holding a share file. |
| **Physical flash / SSD wear-leveling recovery after deletion** | **Out of Scope** | Temp cleanup and Hygiene use standard OS unlinking, which does not ensure physical flash block erasure. |
| **Losing more than $N - T$ shares (or losing every intact payload copy)** | **Out of Scope** | No backdoors or escrow keys exist; loss below threshold is permanently unrecoverable. |

### 1. Single-Point Physical Seizure or Device Theft
* **Threat:** An adversary steals one backup drive or compromises fewer than $T$ share files.
* **Mitigation:** Shamir's Secret Sharing over $GF(2^8)$ provides information-theoretic secrecy for the key fragments alone when fewer than $T$ fragments are known. Because each `.ombracrx` file also contains the encrypted payload and an `HMAC-SHA256` header tag, confidentiality and integrity of the complete file rely on the computational security of the selected AEAD cipher suite, `HKDF-SHA256`, and `HMAC-SHA256`.

### 2. Media Degradation or Partial Share Loss
* **Threat:** One or more cold-storage drives fail, suffer bad sectors, or are lost over time.
* **Mitigation:** Any $T$ shares with intact headers reconstruct the master key, and every `.ombracrx` share carries an encrypted copy of the archive stream. If one selected share's payload is damaged, recovery cleans its staging folder and automatically fails over to the next selected share.

### 3. Share Tampering, Cross-Bundle Splicing, Downgrade & Truncation
* **Threat:** An attacker alters a share index, swaps cipher suite IDs, splices chunks from another vault, truncates a stream, appends trailing bytes, or injects a legacy format header.
* **Mitigation:** Constant-time `HMAC-SHA256` authentication validates every supplied share header against the reconstructed master key before payload decryption starts. Every 1 MiB chunk binds format version, cipher suite, cascade layer ID, bundle ID, chunk index, and length into a 41-byte AAD, terminated by an authenticated EOF closure record. Unsupported legacy headers and trailing bytes are rejected.

### 4. Unencrypted Archive Intermediates During Encryption
* **Threat:** Archive-then-encrypt tools write an unencrypted temporary archive file to disk before encrypting it.
* **Mitigation:** During `split`, source files stream through a bounded in-memory channel directly into parallel AEAD encryption without creating a plaintext TAR file on disk. *(Note: `restore` unpacks decrypted files into a temporary staging folder on the destination disk prior to final verification; use `verify` when you want zero disk writes.)*

### 5. Symmetric Key Margin & Quantum-Computing Considerations
* **Threat:** Harvest-now, decrypt-later capture of long-term cold archives.
* **Mitigation:** Ombracrux avoids classical public-key cryptography (RSA, ECDH) in its encryption workflow, using Shamir threshold splitting paired with 256-bit symmetric AEAD (roughly 128-bit theoretical security margin against generic Grover key search) or a 512-bit combined master key across two independent 256-bit AEAD layers. *Ombracrux has not been formally validated or independently audited for post-quantum security.*

---

## Security Scope & Operational Boundaries

* **Audit Status & Cryptographic Dependencies:** Ombracrux has not undergone an independent third-party security audit. While `chacha20poly1305` and `aes` have received third-party audits, `aes-gcm-siv` and `blahaj` have not. Full details are documented in [SECURITY.md](SECURITY.md).
* **Trusted Source Directory, Portable Paths & Non-Snapshot Archiving:** Symlinks, shortcuts, NTFS reparse points/junctions, and special files are rejected. Ombracrux also rejects Windows-reserved device names, Windows-invalid filename characters, control characters, and segments ending in spaces or dots during preflight, verify, and restore (note that duplicate normalized-path tracking is currently case-sensitive). Ombracrux checks file/directory identity on open plus pre/post-read size, timestamp, and handle-backed identity checks during archiving (falling back to metadata checks on Windows virtual/network filesystems that do not expose stable file indices). However, Ombracrux is not a filesystem snapshot engine and assumes the source directory is not being concurrently mutated by untrusted local processes during an active split.
* **Memory Scaling:** Streaming payload buffers and parallel durability sync batches (256 files per batch) are memory-bounded, while `TarPolicyValidator` path bookkeeping and directory-sync tracking scale linearly with the number of archived files and folders.
* **Secret & Plaintext Memory Handling:** Master keys, `blahaj` Shamir key fragments, `HKDF-SHA256` subkeys, and streaming plaintext archive/AEAD buffers are wrapped in `zeroize::Zeroizing` on a best-effort user-space basis. This cannot guarantee erasure of copies in CPU caches, compiler temporaries, OS kernel buffers, or swap files.
* **Staging Directory Permissions, Durability & Deletion Semantics:** Restoration unpacks into `.ombracrx-restore-*.tmp` inside the chosen output directory (`0700` on Unix; inherited parent directory ACLs on Windows), requests OS/filesystem flushes for restored files and staged directories before publication, publishes via `publish_noclobber` (reporting when `CheckedRenameFallback` is used), and reports explicit `DurabilityReport` outcomes (`Note:` when the OS/filesystem marks directory or read-only file sync unsupported/skipped, `Warning:` on actual sync I/O errors). Multi-share publication commits each share atomically without overwriting existing files, but is not a single atomic filesystem transaction across all $N$ files. Cleanup on error, cancellation, or Hygiene uses standard OS file removal, which unlinks entries but does not guarantee physical block erasure on wear-leveled SSDs or flash drives.
* **Irrecoverable Loss Below Threshold:** There are no backdoors, escrow keys, or password resets. Losing more than $N - T$ shares (or losing every intact payload copy) makes recovery mathematically impossible.
* **Compromised Host OS (Out of Scope):** Ombracrux assumes a trusted local operating system during execution and cannot defend against active malware, rootkits, or live memory scrapers.

---

## Storage Overhead & System Requirements

### Storage Footprint
Ombracrux splits the encryption key into Shamir fragments while storing a complete encrypted copy of the TAR stream inside every `.ombracrx` share so any $T$ shares can recover independently:

* **No Source Folder Overhead:** Encryption creates no temporary files inside your source directory.
* **Destination Space Formula ($N \times A$):** If your source folder produces a TAR stream of size $A$ (file contents plus 512-byte TAR headers, padding, and 1024-byte EOF blocks), creating $N$ shares requires roughly **$N \times A$** bytes plus exact framing overhead:
  * **256-bit suites (`XChaCha20-Poly1305` / `AES-256-GCM-SIV`):** `113 B` header + `20 B` per 1 MiB chunk + `20 B` final EOF record per share.
  * **512-bit Cascaded suite:** `145 B` header + `36 B` per 1 MiB chunk + `36 B` final EOF record per share.
* **Example:** A `1 GB` source archive split into `5` shares requires approximately `5 GB` of destination space (`~1 GB` per `.ombracrx` share).

### Expected Minimum Specifications
* **OS:** Linux (Ubuntu 22.04+, Linux Mint, Debian, Fedora), Windows 10/11 (64-bit), macOS 11+ (Apple Silicon for pre-built releases)
* **Processor:** 64-bit multi-core CPU (parallel AEAD batching scales automatically with available cores, capped at 8 concurrent 1 MiB chunks per batch)
* **Memory:** 4 GB RAM minimum (includes OS, Tauri WebView for GUI, and streaming/path-validation buffers)

---

## Developer Guide: Building & Testing from Source

Ombracrux uses a unified **root Cargo workspace** connecting `crates/ombracrux-core`, `apps/cli`, and `src-tauri` alongside the React/TypeScript frontend, plus an isolated `fuzz/` crate for nightly `libFuzzer` harnesses.

### 1. Prerequisites
* **Node.js:** v20+ and `npm` (required for Desktop GUI only; CLI builds need only Rust)
* **Rust:** Stable toolchain (`rustup`, `cargo`, `rustfmt`, `clippy`)
* **Linux GUI Dependencies (Ubuntu / Mint / Debian):**
```bash
sudo apt update
sudo apt install -y libwebkit2gtk-4.1-dev libgtk-3-dev build-essential curl wget file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev patchelf pkg-config libglib2.0-dev
```

### 2. Local Development & Running CLI
```bash
git clone https://github.com/ABiswasDev/Ombracrux.git
cd Ombracrux

# Run the headless CLI directly (no Node.js required)
cargo run -p ombracrux-cli -- --help

# Run the Desktop GUI in development mode
npm ci
npm run tauri dev
```

### 3. Running Automated Checks, Audits & Parser Fuzzing
The workspace includes automated Rust unit, integration, golden-fixture, and CLI interop tests verified in CI across Linux, Windows, and macOS, covering:

* `crates/ombracrux-core` unit tests: `blahaj` 256-bit and 512-bit Shamir splitting, header authentication, redacted `Debug` output, legacy header rejection, all 3 cipher suites, source-file mutation and handle-backed identity checks (truncation, extension, in-place modification, atomic replacement), mid-copy cancellation, root `.ombracrux-hygiene.lock` exclusion in `archive.rs` and `preflight.rs`, unified `TarPolicyValidator` parity and Windows filename portability checks across `verify` and `restore`, symlink/TOCTOU guards, atomic no-clobber publication (`publish_noclobber`), explicit `SyncStatus`/`DurabilityReport` reporting, shared `ShareOutputTransaction` rollback and lock protection, locked Hygiene scanning/cleaning (including stale lock-file removal), cooperative cancellation, preflight size exactness, locked recovery manifest/HTML escaping, and dry-run stream verification.
* Golden fixture & streaming integration tests: immutable on-disk share fixtures for all 3 cipher suites plus tamper, truncation, trailing-byte, legacy-format rejection, and staging cleanup checks.
* `src-tauri` unit tests: race-free `OperationControl` locking, window-close cancellation guard wakeup, output-inside-source rejection, cancellation abort without failover, destination permission abort, and multi-share failover.
* `apps/cli/tests/interop_tests.rs`: full CLI `split`/`inspect`/`verify`/`restore`/`clean` flows across all 3 cipher suites, core library interop, cross-process active-operation Hygiene lock checks, golden fixture verification, and CLI failover.

Run all formatting, lint, test, dependency audit, and frontend build checks from the **repository root**:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit --deny unsound
npm audit --audit-level=moderate
npm run build
```

Seed the local fuzz corpora and run the standalone `libFuzzer` parser harnesses with their dictionaries (requires Rust `nightly` and `cargo-fuzz`, also executed weekly and on demand via `.github/workflows/fuzz.yml`):

```bash
cargo +nightly test -p ombracrux-core --test golden_v5 generate_fuzz_seed_corpora -- --ignored --nocapture
cargo +nightly fuzz run fuzz_share_header -- -dict="$(pwd)/fuzz/dictionaries/fuzz_share_header.dict" -max_total_time=30
cargo +nightly fuzz run fuzz_payload_stream -- -dict="$(pwd)/fuzz/dictionaries/fuzz_payload_stream.dict" -max_total_time=30
cargo +nightly fuzz run fuzz_tar_policy -- -dict="$(pwd)/fuzz/dictionaries/fuzz_tar_policy.dict" -max_total_time=30
```

*Note: Passing automated tests and fuzzing confirms expected behavior for covered scenarios; it does not constitute an independent cryptographic audit.*

### 4. Building Release Binaries & Installers
```bash
# Build optimized standalone CLI binary (target/release/ombracrux-cli)
cargo build --release -p ombracrux-cli

# Build production Desktop GUI installers
npm run tauri build
```

---

## Project Structure

```plaintext
Ombracrux/
├── .cargo/
│   └── audit.toml                     # Documented RustSec audit configuration
├── .github/
│   ├── dependabot.yml                 # Grouped lockfile-safe weekly dependency updates
│   └── workflows/
│       ├── ci.yml                     # 3-OS workspace CI + npm audit + cargo audit (--deny unsound)
│       ├── fuzz.yml                   # Scheduled & manual seeded nightly libFuzzer parser workflow
│       ├── release.yml                # SHA-pinned Desktop GUI builds, SHA-256 & SLSA attestations
│       └── release-cli.yml            # SHA-pinned Headless CLI builds, SHA-256 & SLSA attestations
├── .vscode/
│   └── extensions.json                # Recommended VS Code workspace extensions
├── Cargo.toml                         # Root Cargo workspace manifest and release/crypto profiles
├── Cargo.lock                         # Unified workspace lockfile
├── LICENSE                            # PolyForm Noncommercial License 1.0.0 terms
├── README.md                          # Project documentation, SOP, and architecture overview
├── SECURITY.md                        # Security policy, wire specification, and audit boundaries
├── index.html                         # Vite/Tauri HTML entry document
├── logo.png                           # Project logo asset
├── package.json                       # Frontend scripts and dependencies
├── package-lock.json                  # Frontend npm lockfile
├── tsconfig.json                      # TypeScript compiler configuration
├── tsconfig.node.json                 # TypeScript configuration for Vite build tooling
├── vite.config.ts                     # Vite bundler configuration
├── docs/
│   ├── QUICKSTART_GUI.md              # Complete Desktop GUI guide and operational SOP
│   └── QUICKSTART_CLI.md              # Complete Headless CLI guide and scripting SOP
├── images/
│   ├── banner.png                     # README banner artwork
│   └── screenshot.png                 # Desktop GUI screenshot
├── public/
│   └── tauri.svg                      # Public static vector asset
├── fuzz/                              # Standalone cargo-fuzz crate (excluded from stable workspace)
│   ├── Cargo.toml
│   ├── dictionaries/
│   │   ├── fuzz_share_header.dict     # Magic, version, Shamir length & cipher-code tokens
│   │   ├── fuzz_payload_stream.dict   # Frame-length boundary & TAR header tokens
│   │   └── fuzz_tar_policy.dict       # POSIX/GNU/PAX TAR header & traversal tokens
│   └── fuzz_targets/
│       ├── fuzz_share_header.rs       # Header parser, round-trip, redaction & Shamir fuzz target
│       ├── fuzz_payload_stream.rs     # Encrypted frame & AEAD stream verifier fuzz target
│       └── fuzz_tar_policy.rs         # TAR archive & TarPolicyValidator invariant fuzz target
├── apps/
│   └── cli/                           # Standalone Headless CLI (ombracrux-cli)
│       ├── Cargo.toml
│       ├── src/
│       │   ├── main.rs                # CLI argument parsing, Ctrl+C handler & command dispatch
│       │   ├── cmd_split.rs           # split & manifest subcommand handlers
│       │   ├── cmd_restore.rs         # inspect, verify & restore subcommand handlers
│       │   └── cmd_clean.rs           # clean (Workspace Hygiene) subcommand handler
│       └── tests/interop_tests.rs     # End-to-end CLI, core, lock, and golden interop tests
├── crates/
│   └── ombracrux-core/                # Shared Cryptographic & Storage Engine (ombracrux-core)
│       ├── Cargo.toml
│       ├── src/
│       │   ├── lib.rs                 # Core module exports
│       │   ├── archive.rs             # Bounded TAR streaming, mutation checks & cancellation
│       │   ├── crypto.rs              # Parallel multi-cipher AEAD streaming & 41-byte AAD framing
│       │   ├── format.rs              # Binary share header, HMAC-SHA256 auth & redacted Debug
│       │   ├── fs_guard/              # Filesystem safety, identity, publication & durability guards
│       │   │   ├── mod.rs             # Public filesystem guard API & PublishMethod handling
│       │   │   ├── durability.rs      # SyncStatus, DurabilityReport & batched tree syncing
│       │   │   ├── unix.rs            # Unix O_NOFOLLOW, dev/ino identity & renameat2/renameatx_np
│       │   │   └── windows.rs         # Windows reparse-point flags, handle identity & MoveFileExW
│       │   ├── hygiene.rs             # Cross-process .ombracrux-hygiene.lock & artifact/lock cleaner
│       │   ├── manifest.rs            # Locked, synced SHA-256 recovery manifest & HTML card
│       │   ├── preflight.rs           # Source directory scanner & byte-exact storage estimator
│       │   ├── restore.rs             # Parallel decryption, durable staging & classified errors
│       │   ├── shares.rs              # blahaj Shamir Secret Sharing (GF(2^8)) with zeroize
│       │   ├── split.rs               # High-level cancellable directory split orchestrator
│       │   ├── tar_policy.rs          # Unified TAR safety & Windows portability validator
│       │   ├── transaction.rs         # Shared ShareOutputTransaction (stage, commit, rollback)
│       │   └── verify.rs              # In-memory parallel AEAD & TAR entry verifier
│       └── tests/
│           ├── fixtures/v5/           # Frozen canonical binary fixtures (all 3 cipher suites)
│           ├── golden_v5.rs           # Golden fixture tests & fuzz seed corpus generator
│           └── streaming.rs           # End-to-end streaming & staging cleanup tests
├── src/                               # Frontend Presentation Layer (React / TypeScript / Vite)
│   ├── App.tsx                        # Main workspace state, Tauri IPC wiring & layout shell
│   ├── App.css                        # Obsidian & Spectral Emerald theme styling
│   ├── main.tsx                       # React DOM entry point
│   ├── types.ts                       # Shared frontend IPC types and formatting helpers
│   ├── vite-env.d.ts                  # Vite TypeScript client types
│   └── components/
│       ├── SplitTab.tsx               # Split workflow inputs, preflight banner & security config
│       ├── RestoreTab.tsx             # Share selection, inspection readout & recovery destination
│       ├── ActionDock.tsx             # 3-stage pipeline indicator, progress bar & cancel controls
│       └── HygieneModal.tsx           # Workspace Hygiene scanner & artifact/stale-lock cleaner UI
└── src-tauri/                         # Tauri Desktop Backend (ombracrux)
    ├── Cargo.toml                     # Tauri member crate manifest
    ├── build.rs                       # Tauri build script
    ├── tauri.conf.json                # Window geometry, CSP security, and bundler config
    ├── capabilities/default.json      # Tauri permission scopes (dialog, opener)
    ├── icons/                         # Application bundle icons
    └── src/
        ├── lib.rs                     # Tauri builder, window-close guard & IPC command registration
        ├── main.rs                    # Desktop application entry point
        ├── state.rs                   # OperationControl, OperationLease, close guard & progress I/O
        ├── cmd_split.rs               # Preview, capacity check & split_action IPC commands
        └── cmd_restore.rs             # Inspect, verify, restore & Hygiene scan/clean IPC commands
```

---

## Author & Maintainer

* **Abhishek Biswas** (AI Systems Strategist & Security Architect) - [@ABiswasDev](https://github.com/ABiswasDev)

---

## License & Trademark Notice

### Source-Available License (PolyForm Noncommercial 1.0.0)
Ombracrux is source-available software licensed under the **[PolyForm Noncommercial License 1.0.0](LICENSE)**.

* **Permitted Noncommercial Use:** Personal use, security research, academic study, non-commercial experimentation, and use by qualifying charitable, educational, public research, and government organizations are permitted under the terms of the [LICENSE](LICENSE).
* **Commercial Use Prohibited:** Any commercial use, including selling, trading, licensing, bundling into commercial products, or using the software in a commercial business operation, is strictly prohibited under the PolyForm Noncommercial License and requires a separate written commercial license agreement from the author.

Required Notice: Copyright (c) 2026 Abhishek Biswas (https://github.com/ABiswasDev/Ombracrux)

### Trademark & Branding Policy
The names **"Ombracrux"**, a part of the **"Ombraveil"** research entity, and all associated logos, emblems, and visual identifiers are proprietary trademarks of **Abhishek Biswas**. While the source code is made available under the PolyForm Noncommercial License 1.0.0, **no license or right to use these trademarks is granted**:

* **No Rebranding as Official Releases:** You may not distribute modified versions or forks of this software under the names "Ombracrux" or "Ombraveil", or use confusingly similar names or logos that imply endorsement by or affiliation with [**Abhishek Biswas**](https://www.linkedin.com/in/abby33459/).
* **Attribution Required on Forks:** Any permitted non-commercial fork or modified redistribution must retain the `Required Notice` above and clearly state that it is an unofficial modification.