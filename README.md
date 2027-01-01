<p align="center">
  <img src="icon.png" alt="ResidentReaper" width="180"/>
</p>

<h1 align="center">ResidentReaper</h1>

<p align="center">
  A fast NTFS forensic tool written in Rust — parses <code>$MFT</code> and <code>$J</code> (USN Journal) artifacts, and hunts for resident data hidden inside MFT entries.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-1.2.0-green?style=flat-square" alt="Version"/>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-blue?style=flat-square" alt="Platform"/>
  <img src="https://img.shields.io/badge/language-Rust-orange?style=flat-square" alt="Rust"/>
</p>

---

## What is ResidentReaper?

ResidentReaper is a DFIR tool inspired by [MFTECmd](https://github.com/EricZimmerman/MFTECmd) by Eric Zimmerman. It reconstructs the full lifecycle of files on NTFS systems by parsing `$MFT` and `$J` (USN Journal) artifacts.

It operates in three modes:

| Mode | Description |
|------|-------------|
| **`mft`** | Parses `$MFT` to CSV using the legacy MFTECmd-compatible schema. |
| **`usn`** | Parses `$J` (USN Journal) to CSV with MFTECmd-compatible output. Performs **USN Rewind** by default to reconstruct historical parent paths. With `$MFT`, seeds directory relationships for entries absent from the journal. |
| **`hunt`** | GUI mode — scans MFT entries for resident data (files stored inline), browse/filter/export them with inline hex viewer. |

### MFTECmd Compatibility

ResidentReaper targets MFTECmd-compatible output. The figures below are from the previous comparison, not a validation against MFTECmd 2026.10.1. The upstream schema and rewind behavior have since changed; see [upstream compatibility notes](UPSTREAM_COMPATIBILITY.md).

| Metric | $MFT | $J (USN Journal) |
|--------|------|-------------------|
| Row count | Exact match | Exact match |
| Column headers | Identical (34 columns) | Identical (13 columns) |
| Cell accuracy | 99.997% | 98.4%* |
| Timestamps | Identical (7-digit fractional seconds) | Identical |
| Forensic flags | SI<FN, uSecZeros, Copied | N/A |
| ADS detection | Zone.Identifier extraction | N/A |

*The previous comparison attributed the remaining differences to the SourceFile format. This does not establish equivalence on other evidence or newer upstream versions.

## Download

Grab the latest binaries from the [Releases](https://github.com/ChickenLoner/ResidentReaper/releases) page:

| Platform | File |
|----------|------|
| Windows  | `ResidentReaper.exe` |
| Linux    | `ResidentReaper` |

## Usage

### Parse $MFT to CSV

```bash
# Auto-named output (e.g., 20260308120000_MFT_Output.csv)
ResidentReaper mft -f $MFT

# Custom output path
ResidentReaper mft -f $MFT -o mft_output.csv

# Allocated entries only
ResidentReaper mft -f $MFT --allocated-only

# JSON output instead of CSV (newline-delimited, one record per line)
ResidentReaper mft -f $MFT --format json
```

### Parse $J (USN Journal) to CSV

```bash
# Rewind active by default — resolves historical paths from the journal itself
ResidentReaper usn -f $J

# Rewind + MFT — fills entries absent from journal, also outputs MFT CSV
ResidentReaper usn -f $J -m $MFT

# Custom output path
ResidentReaper usn -f $J -o usn.csv -m $MFT

# Disable rewind — MFT-only path resolution (pre-v1.2 behavior)
ResidentReaper usn -f $J -m $MFT --raw
```

**USN Rewind** (default) walks the journal in reverse chronological order to reconstruct where files actually were at the time of each event — not just their current location. This can resolve paths for deleted, renamed, and reallocated entries that a current-state-only lookup cannot resolve. MFTECmd 2026.10.1 also supports journal rewind.

When `-m` / `--mft` is provided, the MFT supplements rewind by filling in entries that never appeared in the journal. A full MFT CSV is also written alongside the USN output.

### Resident Hunter (GUI)

```bash
ResidentReaper hunt
# Or pre-load an MFT file:
ResidentReaper hunt -f $MFT
```

The GUI lets you:
- Scan an `$MFT` for resident data (files stored directly inside MFT entries)
- Browse results in a sortable, filterable table with horizontal scrolling
- Search by full path (combined parent path + filename)
- Filter by extension and size range
- View resident data inline with a hex dump viewer
- Copy hex, ASCII, or full hex dump to clipboard
- Select and export resident files to a directory

### Options

| Flag | Description |
|------|-------------|
| `-f, --file` | Path to the artifact file (required) |
| `-o, --output` | Path to output CSV file (auto-named with timestamp if omitted) |
| `--allocated-only` | Only output allocated (in-use) MFT entries (mft mode) |
| `-m, --mft <path>` | Provide $MFT to supplement rewind and output MFT CSV (usn mode) |
| `--raw` | Disable rewind — use MFT-only path resolution (usn mode) |
| `--format <csv\|json>` | Output format: `csv` (MFTECmd-compatible, default) or `json` (newline-delimited, `.jsonl`) — mft/usn modes |
| `--force` | Overwrite an existing output file instead of refusing |
| `-v, --verbose` | Increase logging verbosity (`-v` info, `-vv` debug, `-vvv` trace); `RUST_LOG` overrides |

### Default Output Filenames

If `-o` is not specified, output files are auto-named with a timestamp:

| Mode | Default Filename |
|------|-----------------|
| `mft` | `<yyyyMMddHHmmss>_MFT_Output.csv` |
| `usn` | `<yyyyMMddHHmmss>_J_Output.csv` |
| `usn --mft` | Both `_J_Output.csv` and `_MFT_Output.csv` |

## CSV Output Columns

### $MFT Output (34 columns)

EntryNumber, SequenceNumber, InUse, ParentEntryNumber, ParentSequenceNumber, ParentPath, FileName, Extension, FileSize, ReferenceCount, ReparseTarget, IsDirectory, HasAds, IsAds, SI<FN, uSecZeros, Copied, SiFlags, NameType, Created0x10, Created0x30, LastModified0x10, LastModified0x30, LastRecordChange0x10, LastRecordChange0x30, LastAccess0x10, LastAccess0x30, UpdateSequenceNumber, LogfileSequenceNumber, SecurityId, ObjectIdFileDroid, LoggedUtilStream, ZoneIdContents, SourceFile

### $J (USN Journal) Output (13 columns)

Name, Extension, EntryNumber, SequenceNumber, ParentEntryNumber, ParentSequenceNumber, ParentPath, UpdateSequenceNumber, UpdateTimestamp, UpdateReasons, FileAttributes, OffsetToData, SourceFile

## Analysis Scripts

The `scripts/` directory contains standalone Python analysis scripts that work with ResidentReaper's CSV output. No dependencies required — Python 3.8+ stdlib only.

| Script | Input | Description |
|--------|-------|-------------|
| `timeline.py` | MFT and/or USN CSV | Unified chronological timeline from all MFT timestamps and USN events. Supports `--start`, `--end`, `--path`, `--ext` filters. |
| `usn_activity.py` | USN CSV | USN Journal activity analysis: reason summaries, hourly heatmap, busiest dates, directory hotspots. |
| `prefetch_activity.py` | USN CSV | Program execution timeline from `.pf` (Prefetch) file activity in USN Journal. |
| `lolbin_ingress.py` | USN CSV | Detects file ingress via **certutil** (CryptnetUrlCache + INetCache correlation) and **BITSAdmin** (BIT*.tmp rename chains). |
| `user_files.py` | MFT + USN CSV | Tree view of user Desktop, Downloads, and Documents. Combines MFT (current files) with USN Journal (deleted file recovery). |

### Examples

```bash
# Build a timeline from MFT + USN
python scripts/timeline.py --mft mft.csv --usn usn.csv --start 2025-01-01

# USN activity summary
python scripts/usn_activity.py -f usn.csv --top-dirs 30

# Prefetch execution timeline
python scripts/prefetch_activity.py -f usn.csv

# Detect certutil/BITS file ingress
python scripts/lolbin_ingress.py -f usn.csv

# List user files with tree view (Desktop, Downloads, Documents)
python scripts/user_files.py -f mft.csv --usn usn.csv --depth 2
```

## Building from Source

**Requirements:** [Rust](https://rustup.rs/) toolchain (1.75+)

```bash
# CLI only (default)
cargo build --release

# CLI + GUI
cargo build --release --features gui
```

The binary will be at `target/release/resident-reaper.exe` (Windows) or `target/release/resident-reaper` (Linux).

### Linux GUI Dependencies

```bash
sudo apt-get install -y libgtk-3-dev libxcb-render0-dev libxcb-shape0-dev \
  libxcb-xfixes0-dev libxkbcommon-dev libssl-dev libfontconfig1-dev
```

## License

[MIT](LICENSE)
