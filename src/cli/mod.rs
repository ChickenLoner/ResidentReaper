pub mod color;
pub mod mft_cmd;
pub mod output;
pub mod usn_cmd;

use std::path::PathBuf;

use chrono::Local;
use clap::builder::styling::{AnsiColor, Styles};
use clap::{Parser, Subcommand};

use crate::core::types::Result;

/// Colored help styling (honored by clap when the terminal supports color).
const HELP_STYLES: Styles = Styles::styled()
    .header(AnsiColor::Green.on_default().bold())
    .usage(AnsiColor::Green.on_default().bold())
    .literal(AnsiColor::Cyan.on_default().bold())
    .placeholder(AnsiColor::Cyan.on_default());

#[derive(Parser)]
#[command(
    name = "ResidentReaper",
    version,
    styles = HELP_STYLES,
    about = "NTFS forensic tool - MFT/USN parser and resident data hunter",
    long_about = "\
ResidentReaper - A fast NTFS forensic tool written in Rust

Parses $MFT and $J (USN Journal) artifacts from NTFS file systems,
and hunts for resident data hidden inside MFT entries.

MODES:
  mft   Parse $MFT to CSV (MFTECmd-compatible, 34 columns)
  usn   Parse $J (USN Journal) to CSV (13 columns)
  hunt  Launch Resident Hunter GUI to browse/export resident data

EXAMPLES:
  Parse $MFT to CSV (auto-named output):
    ResidentReaper mft -f \\$MFT

  Parse $MFT to CSV (custom output):
    ResidentReaper mft -f \\$MFT -o mft_output.csv

  Parse $MFT (allocated entries only):
    ResidentReaper mft -f \\$MFT --allocated-only

  Parse USN Journal with rewind (default, resolves historical paths):
    ResidentReaper usn -f \\$J

  Parse USN Journal with rewind + MFT (also outputs MFT CSV):
    ResidentReaper usn -f \\$J -m \\$MFT

  Parse USN Journal without rewind (MFT-only, current state):
    ResidentReaper usn -f \\$J -m \\$MFT --raw

  Launch Resident Hunter GUI:
    ResidentReaper hunt

  Launch Resident Hunter GUI with pre-loaded MFT:
    ResidentReaper hunt -f \\$MFT",
    after_help = "\
GENERAL (all modes):
  -v, --verbose   Increase logging; repeat up to -vvv. RUST_LOG overrides.
  --force         Overwrite an existing output file instead of refusing.
  NO_COLOR env    Set to any value to disable colored output.

OUTPUT DETAILS:
  MFT CSV (34 columns):
    EntryNumber, SequenceNumber, InUse, ParentEntryNumber,
    ParentSequenceNumber, ParentPath, FileName, Extension, FileSize,
    ReferenceCount, ReparseTarget, IsDirectory, HasAds, IsAds, SI<FN,
    uSecZeros, Copied, SiFlags, NameType, Created0x10, Created0x30,
    LastModified0x10, LastModified0x30, LastRecordChange0x10,
    LastRecordChange0x30, LastAccess0x10, LastAccess0x30,
    UpdateSequenceNumber, LogfileSequenceNumber, SecurityId,
    ObjectIdFileDroid, LoggedUtilStream, ZoneIdContents, SourceFile

  USN Journal CSV (13 columns):
    Name, Extension, EntryNumber, SequenceNumber, ParentEntryNumber,
    ParentSequenceNumber, ParentPath, UpdateSequenceNumber,
    UpdateTimestamp, UpdateReasons, FileAttributes, OffsetToData,
    SourceFile

DEFAULT OUTPUT:
  If -o is not specified, output files are auto-named with a timestamp:
    mft mode:  <yyyyMMddHHmmss>_MFT_Output.csv
    usn mode:  <yyyyMMddHHmmss>_J_Output.csv

USN PATH RESOLUTION:
  By default, rewind reconstructs the historical path at the time of each
  event by walking the journal in reverse. This resolves paths for deleted
  and renamed files that MFTECmd shows as PathUnknown.
  When -m is given, MFT fills in entries absent from the journal entirely.
  Use --raw to disable rewind and fall back to MFT-only (current state)."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,

    /// Increase logging verbosity: -v = info, -vv = debug, -vvv = trace
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,
}

/// Refuse to overwrite an existing output file unless `force` is set.
/// Protects prior forensic output from being silently clobbered.
pub fn ensure_writable(path: &std::path::Path, force: bool) -> Result<()> {
    if !force && path.exists() {
        return Err(crate::core::types::ReaperError::Other(format!(
            "output file already exists: {} (use --force to overwrite)",
            path.display()
        )));
    }
    Ok(())
}

/// Initialize the logger from the `-v` count. `RUST_LOG` still overrides if set.
pub fn init_logging(verbose: u8) {
    let level = match verbose {
        0 => log::LevelFilter::Warn,
        1 => log::LevelFilter::Info,
        2 => log::LevelFilter::Debug,
        _ => log::LevelFilter::Trace,
    };
    env_logger::Builder::new()
        .filter_level(level)
        .parse_default_env() // let RUST_LOG override the -v default
        .init();
}

#[derive(Subcommand)]
pub enum Commands {
    /// Parse $MFT file and output CSV (MFTECmd-compatible, 34 columns)
    #[command(
        long_about = "\
Parse an NTFS $MFT file and output a CSV with 34 columns, compatible
with MFTECmd output format (99.997% cell accuracy, identical row counts).

Includes forensic flags: SI<FN timestamp anomalies, uSecZeros, Copied.
Detects ADS (Alternate Data Streams) and extracts Zone.Identifier content."
    )]
    Mft(MftArgs),

    /// Parse $J (USN Journal) file and output CSV (13 columns)
    #[command(
        long_about = "\
Parse an NTFS $J (USN Journal / UsnJrnl:$J) file and output a CSV
with 13 columns, compatible with MFTECmd output format.

By default, performs USN Rewind: builds a path index from the journal
itself to resolve parent paths for deleted or reallocated MFT entries
that MFTECmd shows as PathUnknown.

  --raw       Disable rewind (use current MFT state only)
  -m/--mft    Also resolve paths from $MFT and write MFT CSV output

When -m/--mft is provided:
  - Rewind resolves historical paths; MFT fills entries absent from journal
  - A full MFT CSV is also produced (saved as <output>_MFT_Output.csv)"
    )]
    Usn(UsnArgs),

    /// Launch Resident Hunter GUI - browse and export resident data from MFT
    #[command(
        long_about = "\
Launch the Resident Hunter GUI to scan MFT entries for resident data
(files stored inline within MFT records, typically under 700 bytes).

Features:
  - Scan $MFT and find all resident files
  - Search/filter by path, extension, or size range
  - View hex dump of resident data inline
  - Copy hex, ASCII, or full hex dump to clipboard
  - Export selected or filtered entries to a directory"
    )]
    Hunt(HuntArgs),
}

#[derive(clap::Args)]
pub struct MftArgs {
    /// Path to $MFT file
    #[arg(short, long)]
    pub file: PathBuf,

    /// Path to output CSV file [default: <timestamp>_MFT_Output.csv]
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Only output allocated (in-use) entries
    #[arg(long, default_value_t = false)]
    pub allocated_only: bool,

    /// Output format: csv (MFTECmd-compatible) or json (newline-delimited)
    #[arg(long, value_enum, default_value = "csv")]
    pub format: output::OutputFormat,

    /// Overwrite the output file if it already exists
    #[arg(long, default_value_t = false)]
    pub force: bool,
}

#[derive(clap::Args)]
pub struct UsnArgs {
    /// Path to $J / UsnJrnl:$J file
    #[arg(short, long)]
    pub file: PathBuf,

    /// Path to output CSV file [default: <timestamp>_J_Output.csv]
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Provide $MFT to resolve parent paths and also output MFT CSV
    #[arg(short, long)]
    pub mft: Option<PathBuf>,

    /// Disable rewind path reconstruction (MFT resolution still applies if -m given)
    #[arg(long, default_value_t = false)]
    pub raw: bool,

    /// Output format: csv (MFTECmd-compatible) or json (newline-delimited)
    #[arg(long, value_enum, default_value = "csv")]
    pub format: output::OutputFormat,

    /// Overwrite output file(s) if they already exist
    #[arg(long, default_value_t = false)]
    pub force: bool,
}

/// Generate a timestamped default output filename.
/// Format: `yyyyMMddHHmmss_<label>_Output.<ext>`
pub fn default_output_name(label: &str, ext: &str) -> PathBuf {
    let ts = Local::now().format("%Y%m%d%H%M%S");
    PathBuf::from(format!("{}_{}_Output.{}", ts, label, ext))
}

#[derive(clap::Args)]
pub struct HuntArgs {
    /// Pre-load this $MFT file on startup
    #[arg(short, long)]
    pub file: Option<PathBuf>,
}

pub fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Mft(args) => mft_cmd::run(args),
        Commands::Usn(args) => usn_cmd::run(args),
        Commands::Hunt(args) => {
            #[cfg(feature = "gui")]
            {
                crate::gui::launch(args.file);
                Ok(())
            }
            #[cfg(not(feature = "gui"))]
            {
                let _ = args;
                eprintln!("GUI not compiled. Rebuild with: cargo build --features gui");
                std::process::exit(1);
            }
        }
    }
}
