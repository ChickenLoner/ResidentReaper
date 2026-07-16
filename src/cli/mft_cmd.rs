use std::fs::File;
use std::io::BufWriter;

use indicatif::{ProgressBar, ProgressStyle};

use crate::core::mft_csv::MftCsvRow;
use crate::core::mft_parser;
use crate::core::types::Result;

use super::MftArgs;

pub fn run(args: MftArgs) -> Result<()> {
    let output = args.output.unwrap_or_else(|| super::default_output_name("MFT"));
    super::ensure_writable(&output, args.force)?;

    eprintln!(
        "ResidentReaper - Parsing $MFT: {}",
        args.file.display()
    );

    // Get total entry count for progress bar
    let total = mft_parser::get_entry_count(&args.file)?;

    let pb = ProgressBar::new(total);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("[{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} entries ({per_sec})")
            .unwrap()
            .progress_chars("=>-"),
    );

    // Set up CSV writer
    let file = File::create(&output)?;
    let buf_writer = BufWriter::with_capacity(256 * 1024, file);
    let mut csv_writer = csv::Writer::from_writer(buf_writer);

    let mut count: u64 = 0;

    mft_parser::parse_mft_entries(&args.file, args.allocated_only, |info| {
        let row: MftCsvRow = info.into();
        csv_writer.serialize(&row).map_err(|e| {
            crate::core::types::ReaperError::Csv(e.to_string())
        })?;

        count += 1;
        if count % 1000 == 0 {
            pb.set_position(count);
        }

        Ok(())
    })?;

    csv_writer.flush().map_err(|e| {
        crate::core::types::ReaperError::Io(e)
    })?;

    pb.finish_with_message("done");

    super::color::success(&format!(
        "Complete. {} entries written to {}",
        count,
        output.display()
    ));

    Ok(())
}
