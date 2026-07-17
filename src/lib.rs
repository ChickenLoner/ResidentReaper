//! ResidentReaper — a fast NTFS forensic library.
//!
//! Parses `$MFT` and `$J` (USN Journal) artifacts into MFTECmd-compatible records
//! and hunts for resident data hidden inside MFT entries.
//!
//! The [`core`] module is the reusable parsing API — external tools can depend on
//! this crate and consume [`core::mft_parser`], [`core::usn_parser`], and the record
//! types directly, formatting output any way they like (CSV, JSON, sqlite, …).
//! The `cli` and `gui` modules are the application front-ends built on top of `core`.
//!
//! # Example
//! ```no_run
//! use std::path::Path;
//! use resident_reaper::core::mft_parser::parse_mft_entries;
//!
//! let count = parse_mft_entries(Path::new("$MFT"), false, |entry| {
//!     // do something with each parsed entry
//!     let _ = entry;
//!     Ok(())
//! })?;
//! println!("parsed {count} entries");
//! # Ok::<(), resident_reaper::core::types::ReaperError>(())
//! ```

pub mod core;

#[cfg(feature = "cli")]
pub mod cli;

#[cfg(feature = "gui")]
pub mod gui;
