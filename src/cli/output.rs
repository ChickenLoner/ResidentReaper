//! Output-format selection and a small row sink.
//!
//! `RowWriter` decouples the parse callbacks from the serialization format:
//! both `mft` and `usn` modes push `serde::Serialize` rows into it and it emits
//! either MFTECmd-compatible CSV or newline-delimited JSON (one record per line).

use std::io::Write;

use serde::Serialize;

use crate::core::types::{ReaperError, Result};

/// Output serialization format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum OutputFormat {
    /// MFTECmd-compatible CSV.
    Csv,
    /// Newline-delimited JSON (one record per line).
    Json,
}

impl OutputFormat {
    /// File extension used when auto-naming output for this format.
    pub fn extension(self) -> &'static str {
        match self {
            OutputFormat::Csv => "csv",
            OutputFormat::Json => "jsonl",
        }
    }
}

/// A row sink that serializes records to the chosen format.
pub enum RowWriter<W: Write> {
    Csv(csv::Writer<W>),
    Json(W),
}

impl<W: Write> RowWriter<W> {
    pub fn new(format: OutputFormat, writer: W) -> Self {
        match format {
            OutputFormat::Csv => RowWriter::Csv(csv::Writer::from_writer(writer)),
            OutputFormat::Json => RowWriter::Json(writer),
        }
    }

    /// Serialize one record. CSV writes a header on the first row; JSON writes
    /// one compact object per line.
    pub fn serialize<T: Serialize>(&mut self, row: &T) -> Result<()> {
        match self {
            RowWriter::Csv(w) => w
                .serialize(row)
                .map_err(|e| ReaperError::Csv(e.to_string()))?,
            RowWriter::Json(w) => {
                serde_json::to_writer(&mut *w, row)
                    .map_err(|e| ReaperError::Other(e.to_string()))?;
                w.write_all(b"\n").map_err(ReaperError::Io)?;
            }
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        match self {
            RowWriter::Csv(w) => w.flush().map_err(ReaperError::Io)?,
            RowWriter::Json(w) => w.flush().map_err(ReaperError::Io)?,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize)]
    struct Row {
        a: u32,
        b: &'static str,
    }

    #[test]
    fn json_writes_one_valid_object_per_line() {
        let mut buf = Vec::new();
        {
            let mut w = RowWriter::new(OutputFormat::Json, &mut buf);
            w.serialize(&Row { a: 1, b: "x" }).unwrap();
            w.serialize(&Row { a: 2, b: "y" }).unwrap();
            w.flush().unwrap();
        }
        let s = String::from_utf8(buf).unwrap();
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], r#"{"a":1,"b":"x"}"#);
        // every line must parse as standalone JSON
        for line in lines {
            serde_json::from_str::<serde_json::Value>(line).unwrap();
        }
    }

    #[test]
    fn csv_writes_header_then_rows() {
        let mut buf = Vec::new();
        {
            let mut w = RowWriter::new(OutputFormat::Csv, &mut buf);
            w.serialize(&Row { a: 1, b: "x" }).unwrap();
            w.flush().unwrap();
        }
        let s = String::from_utf8(buf).unwrap();
        assert!(s.starts_with("a,b\n1,x"), "unexpected CSV: {s:?}");
    }

    #[test]
    fn extension_matches_format() {
        assert_eq!(OutputFormat::Csv.extension(), "csv");
        assert_eq!(OutputFormat::Json.extension(), "jsonl");
    }
}
