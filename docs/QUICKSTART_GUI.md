# Ombracrux Desktop GUI Quickstart Guide

The **Ombracrux Desktop Application** provides an offline, passwordless graphical interface for creating, auditing, and recovering Shamir threshold archive vaults on Linux, Windows, and macOS.

Shares created by the Desktop GUI are 100% binary-identical to and interchangeable with `ombracrux-cli`.

## 1. Operational Facts & Boundaries (Read Before Use)

* **Passwordless Threshold Architecture ($T$-of-$N$):** Ombracrux never asks for a password. Every split operation generates a fresh CSPRNG master key (`256-bit` or `512-bit`), splits it mathematically across $N$ shares using Shamir's Secret Sharing (`blahaj` with zeroization), and wipes the key from memory when finished.

  * Any $T$ **shares** from the same bundle are sufficient to reconstruct the key and decrypt the vault.

  * If you lose more than $N - T$ **shares**, recovery is **mathematically impossible**.

* **Storage Capacity Requirement ($N \times$):** Every `.ombracrx` share stores a complete AEAD-encrypted copy of the archive alongside its unique authenticated header and Shamir fragment. Creating 5 shares of a 10 GB folder requires approximately **50 GB** of free space in the destination folder. The built-in preflight scanner calculates this exact requirement before you start.

* **No Plaintext Staging During Split:** Source files are streamed directly into a bounded in-memory TAR channel with zeroized plaintext buffers and encrypted across CPU cores in parallel 1 MiB batches. No temporary plaintext `.tar` file is ever created on disk. *(Payload buffers and durability sync batches are bounded, while TAR path-validation bookkeeping scales with the number of archived files and folders.)*

* **Strict Filesystem, Portability & Mutation Safety:**

  * Source folders cannot be symlinks or contain symbolic links / Windows NTFS junctions.

  * **Cross-Platform Portable Archive Paths:** Ombracrux enforces portable archive paths during preflight and restoration, rejecting Windows-reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), invalid Windows filename characters (`<`, `>`, `:`, `"`, `\`, `|`, `?`, `*`), control characters, and path segments ending in spaces or dots—even when the archive is created on Linux.

  * Source files are verified before and after reading (size, timestamps, and handle-backed file identity on Unix and Windows) to detect mid-archive modification or replacement; close apps writing to the source folder before splitting.

  * Any root-level internal `.ombracrux-hygiene.lock` file from an earlier Ombracrux run is automatically skipped during preflight scanning and archiving (nested user files with the same name are preserved).

  * Output folders cannot be inside (or equal to) the source folder.

  * Existing `.ombracrx`, `.manifest.json`, and `.recovery-card.html` files are never overwritten.

* **Current Wire Format Only:** Older legacy share formats are explicitly rejected to prevent silent downgrade.

* **Host & Media Limitations:** Ombracrux secures your archive at rest across separated drives, not against a compromised operating system, keyloggers/RAM scrapers on the host machine, OS swap files, or flash/SSD wear-leveling retaining deleted temporary blocks.

## 2. Interface Overview

The desktop window is organized into three areas:

1. **Top Header Bar:**

   * **Hygiene Button:** Opens the **Workspace Hygiene** modal to scan and clean orphaned `.ombracrux-*.partial` files, `.ombracrx-restore-*.tmp` staging folders, or stale `.ombracrux-hygiene.lock` files left behind by sudden power loss or crashes.

   * **Mode Switcher (`Split` / `Restore`):** Switches between creating new vaults and verifying/recovering existing shares (locked while an operation is actively running).

2. **Two-Column Workspace:**

   * **Split mode:** Left panel (**Vault Workflow**) handles folder selection and byte-exact preflight storage verification; right panel (**Security Configuration**) handles vault name, cipher algorithm, $T$-of-$N$ threshold parameters, and recovery kit export.

   * **Restore mode:** Left panel (**Recovery Input & Destination**) selects `.ombracrx` shares and an optional unpack destination; right panel (**Share Set Inspection**) automatically validates bundle compatibility, cipher profile, and threshold readiness.

3. **Bottom Execution Dock:**

   * Displays live status messages, a 3-stage pipeline indicator, progress bar with ETA, primary action buttons, and a red **Cancel** button during active runs.

## 3. Workflow 1: Creating Encrypted Threshold Shares (`Split` Tab)

### Step 1: Select Source & Destination Folders

1. Under **Vault Workflow**, click **Select Input Folder to Split** and choose the directory you want to protect.

   * Ombracrux immediately runs a single-pass preflight scan to count files, verify no symlinks or non-portable filenames exist, and calculate the byte-exact TAR and share sizes. Changing the cipher suite or share count recalculates estimates in memory without rescanning.

2. Click **Select Output Folder for Shares** and choose an existing directory **outside** the source folder.

3. Check the **Preflight Verified** banner at the bottom of the left card:

   * Confirms file count, source size, estimated size **Per Share**, **Total ($N \times$)** output size, and **Available** drive space.

   * If free space is insufficient, the banner turns amber (**Insufficient Destination Space**) and disables the start button until you free space, reduce $N$, or choose another drive.

### Step 2: Configure Security Parameters

1. **Vault Name:** Enter an identifier using ASCII letters, digits, underscores (`_`), or hyphens (`-`) (default: `Ombracrux_Vault`). Output files will be named `<VaultName>.part1.ombracrx` through `<VaultName>.partN.ombracrx`.

2. **Cipher Algorithm:** Open the dropdown and select one of the three authenticated encryption profiles:

   * **XChaCha20-Poly1305 (256-bit, Default):** Fast, constant-time software AEAD with 192-bit extended nonce (`20 B/chunk` framing).

   * **AES-256-GCM-SIV (256-bit):** RFC 8452 AES with nonce-misuse resistance and hardware acceleration where supported (`20 B/chunk` framing).

   * **XChaCha20-Poly1305 (AES-256-GCM-SIV) \[512-bit Cascaded\]:** Splits a 512-bit master key across two independent 256-bit AEAD layers (`36 B/chunk` framing). Recommended for maximum long-term cryptographic margin when ~2x CPU encryption time is acceptable.

3. **Total Shares ($N$) & Threshold ($T$):**

   * Set $N$ (`2` to `255`) and $T$ (`1` to $N$).

   * Review the **Tolerance** readout immediately below (for example, `3` of `5` tolerates losing up to `2` shares). If you set $T = 1$, Ombracrux displays an amber warning because any single share alone can decrypt the vault.

4. **Recovery Kit Export (Recommended):**

   * Keep **Export SHA-256 manifest (.json) & printable recovery card (.html)** checked. These files contain **no source paths and no secret key material**, only bundle metadata, threshold rules, and SHA-256 file checksums for future integrity checks.

### Step 3: Execute & Monitor

1. Click **Create Secure Shares**. The backend performs a fresh preflight validation scan before archiving to ensure the source directory and free space are still valid.

2. Track the 3-stage pipeline:

   * `1. Preflight & Keys` -> `2. Parallel AEAD Stream` -> `3. Staged Commit`.

3. **What to expect at 99%:** On USB flash drives or external HDDs, the status bar will display **`Syncing shares to disk...`** while the operating system and filesystem are asked to flush buffered writes and metadata to persistent storage. Actual power-loss durability depends on filesystem and storage-device behavior; Ombracrux reports synchronization operations that are unsupported, skipped, or unsuccessful. Wait for this flush to finish before unplugging any drive.

4. Once all shares finish syncing, Ombracrux publishes each share atomically from its hidden `.partial` file to its final `.ombracrx` filename without overwriting existing files (rolling back previously published shares on a handled commit failure; multi-share publication is not a single atomic filesystem transaction), syncs output directory metadata where supported, and exports the synced manifest and recovery card under the same shared directory coordination lock. If the platform or filesystem does not support directory metadata sync (for example, on Windows) or falls back to a checked rename on filesystems without atomic no-replace support (such as FAT32, exFAT, or FUSE), the completion message appends a `Note:`; actual post-publish sync I/O errors append a `Warning:` while keeping published shares intact.

### Cancelling Mid-Run

* Click the red **Cancel** button in the bottom dock at any time during an active operation.

* Ombracrux cooperatively halts the archive and parallel AEAD workers, deletes all `.partial` temporary files, rolls back any uncommitted state, and resets the dock with a `Cancelled` status.

* **Closing the Window:** Closing the application window during an active operation also requests cooperative cancellation and allows a short cleanup interval before the window is destroyed. Prefer the **Cancel** button when possible so you can observe the operation's cancellation status.

## 4. Workflow 2: Auditing Shares in Memory (`Restore` Tab -> Dry-Run Verify)

Run a dry-run audit immediately after creating shares, and periodically every 6 to 12 months, to confirm your shares have not suffered silent bit rot without exposing plaintext on disk.

1. Switch to the **Restore** tab.

2. Click **Select Threshold Share Files**, then hold `Ctrl` (or `Shift` / `Cmd`) to select at least $T$ `.ombracrx` files (or select all $N$ shares to audit the entire set).

3. Review the **Share Set Inspection** panel on the right:

   * Displays the auto-detected **Cipher Suite**, selected **Share Indices** (`#1, #2, ...`), **Required ($T$ of $N$)**, **Per-share size**, and **Full verify read** total.

   * Immediately flags mismatched bundles, duplicate share indices, corrupted headers, or insufficient share count.

4. Leave the **Output Folder** blank (not needed for dry-run verification) and click **Verify Shares (Dry Run)**.

5. Ombracrux reconstructs the key in memory, verifies every HMAC-SHA256 header, decrypts every selected share stream in parallel RAM, validates TAR entry paths/types under the shared TAR policy, and verifies the final EOF record.

6. A green completion message confirms: **`100% Intact ... Zero files written to disk.`**

## 5. Workflow 3: Recovering & Unpacking a Vault (`Restore` Tab -> Recover & Unpack)

1. Switch to the **Restore** tab.

2. Click **Select Threshold Share Files** and select at least $T$ shares from the same bundle.

   * **Tip:** If you have more than $T$ shares available (e.g., 4 shares for a 3-of-5 vault), select all of them so **Automatic Payload Failover** has spare copies if one share has disk corruption.

3. Click **Select Destination Folder for Recovery** and pick an existing directory with enough free space for the extracted folder.

4. Click **Recover & Unpack**.

5. Ombracrux holds a shared directory lock (`.ombracrux-hygiene.lock`), unpacks into a hidden private staging folder (`.ombracrx-restore-<hex>.tmp`) under the unified TAR policy, verifies the authenticated EOF record, requests OS/filesystem flushes for restored files and staged directories, publishes the recovered folder as `Ombracrux-Restored-<32-hex>` via atomic no-clobber publication where supported, and syncs parent directory metadata.

   * On filesystems that do not support atomic no-replace publication (such as FAT32, exFAT, or FUSE), Ombracrux uses a checked-rename fallback that checks the destination before renaming (without the same atomic no-clobber guarantee against a concurrent writer) and surfaces a notice in the completion message.

   * If the first share's payload is corrupted, Ombracrux automatically deletes the failed staging directory, displays a failover status message, and retries the next intact share.

   * If all shares are corrupted, or if you click **Cancel**, the staging directory is deleted so no partial plaintext folder is ever published.

   * If publication succeeds but some durability syncs were unsupported/skipped by the platform or filesystem (for example, directory sync or read-only file sync on Windows), Ombracrux reports the restored path along with an informational `Note:` (or a `Warning:` if a sync I/O error occurred) rather than marking the restore as failed.

## 6. Workflow 4: Cleaning Crash Artifacts (`Hygiene` Modal)

Normal errors and cancellations clean up temporary files and the coordination lock automatically. Use **Workspace Hygiene** if your computer experienced a sudden power cut, kernel panic, or force-quit mid-operation.

1. Click **Hygiene** in the top-right header bar.

2. Click **Browse** to select the output folder or USB drive you want to inspect (if you already chose an output folder in the main window, Ombracrux pre-fills and scans it automatically).

3. Review the list of detected crash artifacts:

   * **Partial Share File:** `.ombracrux-*.partial`

   * **Restore Staging Folder:** `.ombracrx-restore-*.tmp`

   * **Stale Hygiene Lock File:** `.ombracrux-hygiene.lock` (only listed when no active operation holds the lock)

4. Click **Clean Orphaned Artifacts** to remove only those verified temporary artifacts and reclaim disk space.

**Cross-Process Safety Guarantee:** Hygiene checks the directory coordination lock (`.ombracrux-hygiene.lock`) before deleting anything. If another Ombracrux GUI or CLI process is actively splitting, restoring, or writing manifests in that folder, Hygiene skips cleanup and leaves active temporary files and the active lock untouched. Otherwise, Hygiene acquires an exclusive lock, re-enumerates and removes orphaned `.partial` and `.tmp` artifacts, and removes any stale `.ombracrux-hygiene.lock` file only after safely releasing its exclusive guard. Hygiene also skips symbolic links and **never** modifies or deletes completed `.ombracrx` shares, `.manifest.json` files, `.recovery-card.html` cards, or any other user files. Note that cleanup uses standard OS unlinking and does not guarantee physical flash block erasure on SSDs or USB drives.

## 7. Standard Operating Procedures (SOP) & Best Practices

### SOP: Safe Cold-Storage Creation

1. **Work offline when protecting high-value archives.** Disconnect networking during split/restore if your threat model requires air-gapped handling.

2. **Stage to local SSD first, then distribute:** Creating 5 large shares directly onto a slow USB 2.0 stick takes significantly longer during `Syncing shares to disk...`. Split to a local folder first, run **Verify Shares (Dry Run)** on all 5 shares, copy 1 share per physical USB/drive, verify SHA-256 hashes against `<VaultName>.manifest.json`, safely eject each drive, and then delete the local staging folder.

3. **Separate shares geographically:** Never keep $T$ or more shares in the same room, safe, or cloud drive.

4. **Store the Recovery Card separately from the source data:** Open `<VaultName>.recovery-card.html` in any offline browser, print it, and annotate where Share #1 through Share #$N$ are physically stored.

5. **Run a recovery drill on dummy data first:** Before relying on a new drive or threshold policy, split a sample folder, move shares to your target drives, recover into a test directory, and confirm your workflow end-to-end.

### Recommended Threshold Profiles

| Use Case | Recommended ($T$-of-$N$) | Can Lose | Notes |
| :--- | :---: | :---: | :--- |
| Personal backup across home + offsite + family | **2-of-3** | 1 share | Best balance of storage cost ($3\times$) and resilience. |
| High-value archive / inheritance / multi-site | **3-of-5** | 2 shares | Survives simultaneous loss of 2 drives while preventing any 2 colluding copies from decrypting. |
| Pure redundancy (NOT threshold confidentiality) | **1-of-2** | 1 share | **Warning:** Any single share decrypts the vault alone. Only use if confidentiality between share holders is not required. |

## 8. Troubleshooting

| Symptom / Message | Likely Cause | Action |
| :--- | :--- | :--- |
| **Preflight Error: Symlinks are not currently supported** | A symbolic link or Windows NTFS junction exists inside the source directory. | Remove or resolve the symlink inside the source folder, then re-select the folder. |
| **Preflight Error: Windows reserved device name / invalid filename character / trailing space or dot** | A file or folder inside the source directory uses a name that cannot be restored safely on Windows (e.g., `CON.txt`, `a:b`, or trailing `.`). | Rename the offending file or folder to a cross-platform portable name, then re-select the folder. |
| **Source file modified during archiving** | A file inside the source folder changed while Ombracrux was reading it. | Close applications modifying the source folder and start the split again. |
| **Insufficient Destination Space** banner | Free disk space is smaller than $N \times \text{estimated share size}$. | Pick a larger destination drive, reduce Total Shares ($N$), or free up space. |
| Progress pauses at **99%** with `Syncing shares to disk...` | OS and filesystem are flushing large write caches to USB/external media. | Wait until status changes to `Completed!`; do **not** unplug the drive early. |
| **Share Set Error: Share mismatch** | Selected `.ombracrx` files come from different split runs. | Check filenames or open `<VaultName>.manifest.json` / `.recovery-card.html` to select shares with the same Bundle ID. |
| **Share Set Error: Duplicate share index detected** | Two copies of the same part number (e.g., two copies of `part1`) were selected. | Deselect duplicates and choose distinct share indices (`part1`, `part2`, `part3`, ...). |
| **Error: Output already exists. Nothing was overwritten** | Target share or manifest filename already exists in output folder. | Change the **Vault Name** or choose a clean output folder. |
| **Hygiene skipped cleanup (directory in use)** | Another Ombracrux GUI or CLI process currently holds `.ombracrux-hygiene.lock` in that folder. | Wait for the active operation to complete, then scan and clean again. |
| Orphaned hidden `.partial`, `.tmp`, or stale `.ombracrux-hygiene.lock` files after a power failure | Process terminated abruptly before cleanup could run. | Click **Hygiene** in the top bar, scan the folder, and click **Clean Orphaned Artifacts**. |