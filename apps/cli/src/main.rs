mod cmd_clean;
mod cmd_restore;
mod cmd_split;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::Result;
use clap::{Parser, Subcommand};

use ombracrux_core::crypto::CHUNK_SIZE;

pub(crate) const IO_BUFFER_BYTES: usize = CHUNK_SIZE + 64;
pub(crate) const CANCELLED_MESSAGE: &str = "Operation cancelled by user";

#[derive(Parser, Debug)]
#[command(
    name = "ombracrux-cli",
    version,
    about = "Ombracrux headless CLI for passwordless Shamir threshold archive vaults"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Encrypt and split a source directory into N threshold shares (any T recover)
    Split {
        /// Source directory to archive and encrypt
        #[arg(short = 'i', long = "input")]
        input: PathBuf,

        /// Destination directory where encrypted .ombracrx shares will be written
        #[arg(short = 'o', long = "output")]
        output: PathBuf,

        /// Vault filename prefix (ASCII letters, digits, underscores, hyphens)
        #[arg(short = 'n', long = "name", default_value = "Ombracrux_Vault")]
        name: String,

        /// Minimum shares required to recover (1 <= threshold <= shares)
        #[arg(short = 't', long = "threshold")]
        threshold: u8,

        /// Total number of shares to generate (2..=255)
        #[arg(short = 's', long = "shares")]
        shares: u8,

        /// Cipher suite: xchacha20, aes256gcmsiv, or cascaded (full wire codes also accepted)
        #[arg(short = 'c', long = "cipher", default_value = "xchacha20-poly1305")]
        cipher: String,

        /// Export SHA-256 manifest (.json) and printable recovery card (.html)
        #[arg(long = "manifest")]
        manifest: bool,
    },

    /// Inspect headers and compatibility of one or more .ombracrx share files
    Inspect {
        /// Emit machine-readable JSON output
        #[arg(long = "json")]
        json: bool,

        /// Share files to inspect
        #[arg(required = true)]
        shares: Vec<PathBuf>,
    },

    /// Dry-run authenticate all selected shares completely in memory (zero disk writes)
    Verify {
        /// Share files to authenticate (must provide at least T shares)
        #[arg(required = true)]
        shares: Vec<PathBuf>,
    },

    /// Reconstruct master key and unpack recovered folder into a unique child directory
    Restore {
        /// Existing destination directory where Ombracrux-Restored-<hex> will be created
        #[arg(short = 'o', long = "output")]
        output: PathBuf,

        /// Share files to use for key reconstruction and automatic payload failover
        #[arg(required = true)]
        shares: Vec<PathBuf>,
    },

    /// Generate a SHA-256 recovery manifest (.json) and printable HTML card from existing shares
    Manifest {
        /// Output directory for <name>.manifest.json and <name>.recovery-card.html
        #[arg(short = 'o', long = "output")]
        output: PathBuf,

        /// Vault name for manifest metadata and output filenames
        #[arg(short = 'n', long = "name")]
        name: String,

        /// Completed share files belonging to the same bundle
        #[arg(required = true)]
        shares: Vec<PathBuf>,
    },

    /// Scan and remove orphaned .ombracrux-*.partial files and .ombracrx-restore-*.tmp folders
    Clean {
        /// Directory to inspect for orphaned crash artifacts
        #[arg(short = 'd', long = "dir")]
        dir: PathBuf,

        /// List orphaned artifacts without deleting anything
        #[arg(long = "dry-run")]
        dry_run: bool,
    },
}

fn run(cli: Cli, cancel: Arc<AtomicBool>) -> Result<()> {
    match cli.command {
        Commands::Split {
            input,
            output,
            name,
            threshold,
            shares,
            cipher,
            manifest,
        } => cmd_split::cmd_split(
            &input, &output, &name, threshold, shares, &cipher, manifest, cancel,
        ),
        Commands::Inspect { json, shares } => cmd_restore::cmd_inspect(&shares, json, &cancel),
        Commands::Verify { shares } => cmd_restore::cmd_verify(&shares, &cancel),
        Commands::Restore { output, shares } => cmd_restore::cmd_restore(&shares, &output, &cancel),
        Commands::Manifest {
            output,
            name,
            shares,
        } => cmd_split::cmd_manifest(&output, &name, &shares),
        Commands::Clean { dir, dry_run } => cmd_clean::cmd_clean(&dir, dry_run),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_signal = Arc::clone(&cancel);

    let _ = ctrlc::set_handler(move || {
        if !cancel_signal.swap(true, Ordering::Relaxed) {
            eprintln!("\nCancellation requested; cleaning up temporary files...");
        }
    });

    match run(cli, Arc::clone(&cancel)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if cancel.load(Ordering::Relaxed) {
                eprintln!("{CANCELLED_MESSAGE}. Temporary artifacts cleaned up.");
                ExitCode::from(130)
            } else {
                eprintln!("Error: {error}");
                ExitCode::FAILURE
            }
        }
    }
}
