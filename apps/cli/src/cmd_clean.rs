use std::path::Path;

use anyhow::Result;

use ombracrux_core::fs_guard::DurabilityReport;
use ombracrux_core::hygiene::{clean_hygiene_dir, scan_hygiene_dir};

pub(crate) fn format_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "0 B".to_string();
    }
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 || value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub(crate) fn emit_durability_notice(report: &DurabilityReport, notice: Option<&str>) {
    if let Some(message) = notice {
        if report.has_errors() {
            eprintln!("Warning: {message}");
        } else {
            eprintln!("Note: {message}");
        }
    }
}

pub(crate) fn cmd_clean(dir: &Path, dry_run: bool) -> Result<()> {
    if dry_run {
        let scan = scan_hygiene_dir(dir)?;

        if scan.active_operation {
            println!(
                "Directory in use: an active Ombracrux operation currently holds the lock on {}.",
                scan.target_dir.display()
            );
        }

        if scan.artifacts.is_empty() {
            println!(
                "Folder is clean. No orphaned Ombracrux temporary artifacts found in {}.",
                scan.target_dir.display()
            );
            return Ok(());
        }

        for item in &scan.artifacts {
            println!(
                "  [{}] {} ({})",
                item.kind.as_str(),
                item.name,
                format_bytes(item.size_bytes)
            );
        }

        println!(
            "Dry run: found {} temporary artifact(s) totaling {}. No files were deleted.",
            scan.artifacts.len(),
            format_bytes(scan.total_bytes)
        );
        return Ok(());
    }

    // Always acquire the exclusive lock and re-enumerate fresh inside `clean_hygiene_dir`
    // rather than trusting an earlier dry-run scan.
    let cleaned = clean_hygiene_dir(dir)?;

    if cleaned.active_operation {
        println!(
            "Skipped cleanup: directory is currently in use by an active Ombracrux operation ({} temporary artifact(s) untouched).",
            cleaned.skipped_count
        );
        return Ok(());
    }

    if cleaned.removed_count == 0 && cleaned.skipped_count == 0 {
        println!(
            "Folder is clean. No orphaned Ombracrux temporary artifacts found in {}.",
            dir.display()
        );
        return Ok(());
    }

    println!(
        "Removed {} orphaned artifact(s) ({} reclaimed, {} skipped).",
        cleaned.removed_count,
        format_bytes(cleaned.reclaimed_bytes),
        cleaned.skipped_count
    );

    Ok(())
}
