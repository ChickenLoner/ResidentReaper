use std::path::Path;

use memmap2::Mmap;

use super::bytes::{decode_utf16le, read_i64_le, read_u16_le, read_u32_le, read_u64_le};
use super::types::{Result, ReaperError};

/// Entry in the rewind path map: name and parent reference for a given (entry, seq) allocation.
pub struct UsnPathEntry {
    pub name: String,
    pub parent_entry_number: u64,
    pub parent_sequence_number: u16,
}

/// Collect all USN records into a Vec for in-memory reverse-chronological processing.
/// Outcome of a journal parse: records emitted vs. malformed records skipped.
/// `skipped` counts record-shaped regions that failed to parse — surfacing the
/// silent data loss a forensic tool must never hide.
#[derive(Default, Clone, Copy, Debug)]
pub struct ParseStats {
    pub parsed: u64,
    pub skipped: u64,
}

/// Collect all USN records into memory (needed for reverse-chronological rewind).
pub fn collect_records(usn_path: &Path) -> Result<Vec<UsnRecord>> {
    collect_records_with_progress(usn_path, |_, _| {}).map(|(records, _)| records)
}

/// Like [`collect_records`] but reports byte progress `(processed, total)` and
/// returns the parse statistics (including skipped/corrupt record count).
pub fn collect_records_with_progress<P>(
    usn_path: &Path,
    mut progress: P,
) -> Result<(Vec<UsnRecord>, ParseStats)>
where
    P: FnMut(usize, usize),
{
    let mut records = Vec::new();
    let stats = parse_usn_journal(
        usn_path,
        |record| {
            records.push(record);
            Ok(())
        },
        &mut progress,
    )?;
    Ok((records, stats))
}

/// Parsed USN_RECORD_V2 entry.
pub struct UsnRecord {
    pub name: String,
    pub extension: String,
    pub entry_number: u64,
    pub sequence_number: u16,
    pub parent_entry_number: u64,
    pub parent_sequence_number: u16,
    pub usn: i64,
    pub timestamp: u64, // Windows FILETIME
    pub reason: u32,
    pub source_info: u32,
    pub security_id: u32,
    pub file_attributes: u32,
    pub offset_to_data: i64, // Offset within the USN journal file
}

/// USN reason flag definitions matching MFTECmd output strings (C# enum names).
const USN_REASONS: &[(u32, &str)] = &[
    (0x00000001, "DataOverwrite"),
    (0x00000002, "DataExtend"),
    (0x00000004, "DataTruncation"),
    (0x00000010, "NamedDataOverwrite"),
    (0x00000020, "NamedDataExtend"),
    (0x00000040, "NamedDataTruncation"),
    (0x00000100, "FileCreate"),
    (0x00000200, "FileDelete"),
    (0x00000400, "EaChange"),
    (0x00000800, "SecurityChange"),
    (0x00001000, "RenameOldName"),
    (0x00002000, "RenameNewName"),
    (0x00004000, "IndexableChange"),
    (0x00008000, "BasicInfoChange"),
    (0x00010000, "HardLinkChange"),
    (0x00020000, "CompressionChange"),
    (0x00040000, "EncryptionChange"),
    (0x00080000, "ObjectIdChange"),
    (0x00100000, "ReparsePointChange"),
    (0x00200000, "StreamChange"),
    (0x00400000, "TransactedChange"),
    (0x00800000, "IntegrityChange"),
    (0x80000000, "Close"),
];

/// Source info flag definitions.
const USN_SOURCE_INFO: &[(u32, &str)] = &[
    (0x00000001, "DATA_MANAGEMENT"),
    (0x00000002, "AUXILIARY_DATA"),
    (0x00000004, "REPLICATION_MANAGEMENT"),
    (0x00000008, "CLIENT_REPLICATION_MANAGEMENT"),
];

/// Decode USN reason flags to pipe-separated string.
/// Matches C# [Flags] enum ToString(): if unknown bits present, output raw integer.
pub fn decode_reason(reason: u32) -> String {
    if reason == 0 {
        return String::new();
    }
    let known_bits: u32 = USN_REASONS.iter().map(|(f, _)| *f).fold(0u32, |a, b| a | b);
    if reason & !known_bits != 0 {
        return reason.to_string();
    }
    let mut buf = String::with_capacity(64);
    let mut first = true;
    for &(flag, name) in USN_REASONS {
        if reason & flag != 0 {
            if !first { buf.push('|'); }
            buf.push_str(name);
            first = false;
        }
    }
    buf
}

/// Decode USN source info flags to pipe-separated string.
pub fn decode_source_info(source: u32) -> String {
    if source == 0 {
        return String::new();
    }
    let mut buf = String::with_capacity(64);
    let mut first = true;
    for &(flag, name) in USN_SOURCE_INFO {
        if source & flag != 0 {
            if !first { buf.push('|'); }
            buf.push_str(name);
            first = false;
        }
    }
    buf
}

/// Parse a $J (USN Journal) file and yield records via callback.
///
/// `progress` is called periodically with `(current_byte_offset, total_bytes)` so
/// callers can drive a progress bar over the slow whole-file collect pass.
/// Returns [`ParseStats`] with the parsed and skipped (malformed) record counts.
pub fn parse_usn_journal<F, P>(
    usn_path: &Path,
    mut callback: F,
    mut progress: P,
) -> Result<ParseStats>
where
    F: FnMut(UsnRecord) -> Result<()>,
    P: FnMut(usize, usize),
{
    let file = std::fs::File::open(usn_path)?;
    let mmap = unsafe { Mmap::map(&file)? };
    parse_usn_bytes(&mmap[..], &mut callback, &mut progress)
}

fn parse_usn_bytes<F, P>(data: &[u8], mut callback: F, mut progress: P) -> Result<ParseStats>
where
    F: FnMut(UsnRecord) -> Result<()>,
    P: FnMut(usize, usize),
{
    let len = data.len();

    let mut offset: usize = 0;
    let mut stats = ParseStats::default();
    let mut last_reported: usize = 0;
    const PROGRESS_STEP: usize = 4 * 1024 * 1024; // report every 4 MiB

    // Skip leading zeros (sparse file region)
    offset = skip_zeros(data, offset);

    while offset + 60 <= len {
        if offset - last_reported >= PROGRESS_STEP {
            progress(offset, len);
            last_reported = offset;
        }

        // Read record length
        let record_len = read_u32_le(data, offset) as usize;

        // Skip genuine sparse padding. A zero length with nonzero bytes in
        // the first aligned block is malformed; force forward progress.
        if record_len == 0 {
            let next = skip_zeros(data, offset);
            if next == offset {
                stats.skipped += 1;
                offset += 8;
                offset = skip_zeros(data, offset);
            } else {
                offset = next;
            }
            continue;
        }

        // Validate record length
        if record_len < 60 || offset + record_len > len {
            // Try to advance past corrupt data
            stats.skipped += 1;
            offset += 8;
            offset = skip_zeros(data, offset);
            continue;
        }

        // Read major version
        let major_version = read_u16_le(data, offset + 4);

        if major_version == 2 {
            match parse_usn_v2(data, offset, record_len) {
                Ok(record) => {
                    callback(record)?;
                    stats.parsed += 1;
                }
                Err(_) => stats.skipped += 1,
            }
        } else if major_version == 3 {
            match parse_usn_v3(data, offset, record_len) {
                Ok(record) => {
                    callback(record)?;
                    stats.parsed += 1;
                }
                Err(_) => stats.skipped += 1,
            }
        } else {
            // Unknown version: a record-shaped region we cannot emit — count it.
            stats.skipped += 1;
        }

        offset += record_len;
        // Align to 8-byte boundary
        offset = (offset + 7) & !7;
    }

    progress(len, len);
    Ok(stats)
}

/// Extract file extension with leading dot (matching C# Path.GetExtension).
fn extract_extension_dotted(filename: &str) -> String {
    if let Some(pos) = filename.rfind('.') {
        if pos < filename.len() - 1 {
            return filename[pos..].to_string();
        }
    }
    String::new()
}

/// Parse a USN_RECORD_V2 at the given offset.
fn parse_usn_v2(data: &[u8], offset: usize, record_len: usize) -> Result<UsnRecord> {
    // V2 layout:
    // 0:  RecordLength (4)
    // 4:  MajorVersion (2)
    // 6:  MinorVersion (2)
    // 8:  FileReferenceNumber (8)
    // 16: ParentFileReferenceNumber (8)
    // 24: Usn (8)
    // 32: TimeStamp (8)
    // 40: Reason (4)
    // 44: SourceInfo (4)
    // 48: SecurityId (4)
    // 52: FileAttributes (4)
    // 56: FileNameLength (2)
    // 58: FileNameOffset (2)
    // 60: FileName (variable, UTF-16LE)

    let file_ref = read_u64_le(data, offset + 8);
    let parent_ref = read_u64_le(data, offset + 16);
    let usn = read_i64_le(data, offset + 24);
    let timestamp = read_u64_le(data, offset + 32);
    let reason = read_u32_le(data, offset + 40);
    let source_info = read_u32_le(data, offset + 44);
    let security_id = read_u32_le(data, offset + 48);
    let file_attributes = read_u32_le(data, offset + 52);
    let file_name_length = read_u16_le(data, offset + 56) as usize;
    let file_name_offset = read_u16_le(data, offset + 58) as usize;

    // Decompose file reference: lower 48 bits = entry, upper 16 bits = sequence
    let entry_number = file_ref & 0x0000_FFFF_FFFF_FFFF;
    let sequence_number = (file_ref >> 48) as u16;
    let parent_entry_number = parent_ref & 0x0000_FFFF_FFFF_FFFF;
    let parent_sequence_number = (parent_ref >> 48) as u16;

    // Read filename (UTF-16LE). Bound by record_len so a short record can't read
    // filename bytes belonging to the following record.
    let name_start = offset + file_name_offset;
    let name_end = name_start + file_name_length;
    if name_end > data.len() || name_end > offset + record_len {
        return Err(ReaperError::UsnParse("Filename extends beyond record".into()));
    }
    let name = decode_utf16le(&data[name_start..name_end]);
    let extension = extract_extension_dotted(&name);

    Ok(UsnRecord {
        name,
        extension,
        entry_number,
        sequence_number,
        parent_entry_number,
        parent_sequence_number,
        usn,
        timestamp,
        reason,
        source_info,
        security_id,
        file_attributes,
        offset_to_data: offset as i64,
    })
}

/// Parse a USN_RECORD_V3 at the given offset.
/// V3 uses 128-bit file references instead of 64-bit.
fn parse_usn_v3(data: &[u8], offset: usize, record_len: usize) -> Result<UsnRecord> {
    // V3 layout:
    // 0:  RecordLength (4)
    // 4:  MajorVersion (2)
    // 6:  MinorVersion (2)
    // 8:  FileReferenceNumber (16) - 128-bit
    // 24: ParentFileReferenceNumber (16) - 128-bit
    // 40: Usn (8)
    // 48: TimeStamp (8)
    // 56: Reason (4)
    // 60: SourceInfo (4)
    // 64: SecurityId (4)
    // 68: FileAttributes (4)
    // 72: FileNameLength (2)
    // 74: FileNameOffset (2)
    // 76: FileName (variable, UTF-16LE)

    // A V3 header is 76 bytes. The main-loop gate only enforces >= 60, so reject
    // a V3 record whose own record_len can't cover the header here — otherwise the
    // reads below would pull fields from the next record.
    if record_len < 76 || offset + 76 > data.len() {
        return Err(ReaperError::UsnParse("V3 record too short".into()));
    }

    // For V3, use lower 64 bits of 128-bit reference (same decomposition)
    let file_ref = read_u64_le(data, offset + 8);
    let parent_ref = read_u64_le(data, offset + 24);
    let usn = read_i64_le(data, offset + 40);
    let timestamp = read_u64_le(data, offset + 48);
    let reason = read_u32_le(data, offset + 56);
    let source_info = read_u32_le(data, offset + 60);
    let security_id = read_u32_le(data, offset + 64);
    let file_attributes = read_u32_le(data, offset + 68);
    let file_name_length = read_u16_le(data, offset + 72) as usize;
    let file_name_offset = read_u16_le(data, offset + 74) as usize;

    let entry_number = file_ref & 0x0000_FFFF_FFFF_FFFF;
    let sequence_number = (file_ref >> 48) as u16;
    let parent_entry_number = parent_ref & 0x0000_FFFF_FFFF_FFFF;
    let parent_sequence_number = (parent_ref >> 48) as u16;

    let name_start = offset + file_name_offset;
    let name_end = name_start + file_name_length;
    if name_end > data.len() || name_end > offset + record_len {
        return Err(ReaperError::UsnParse("V3 filename extends beyond record".into()));
    }
    let name = decode_utf16le(&data[name_start..name_end]);
    let extension = extract_extension_dotted(&name);

    Ok(UsnRecord {
        name,
        extension,
        entry_number,
        sequence_number,
        parent_entry_number,
        parent_sequence_number,
        usn,
        timestamp,
        reason,
        source_info,
        security_id,
        file_attributes,
        offset_to_data: offset as i64,
    })
}

/// Skip zero-filled regions in the data. Returns the next non-zero offset.
fn skip_zeros(data: &[u8], mut offset: usize) -> usize {
    // Skip in 4KB chunks first for efficiency
    while offset + 4096 <= data.len() {
        if data[offset..offset + 4096].iter().all(|&b| b == 0) {
            offset += 4096;
        } else {
            break;
        }
    }
    // Fine-grained skip in 8-byte chunks (record alignment)
    while offset + 8 <= data.len() {
        if data[offset..offset + 8].iter().all(|&b| b == 0) {
            offset += 8;
        } else {
            break;
        }
    }
    offset
}

// Little-endian byte readers and UTF-16LE decoding are shared via `super::bytes`.

#[cfg(test)]
mod tests {
    use super::*;

    /// "AB" in UTF-16LE.
    const AB: [u8; 4] = [0x41, 0x00, 0x42, 0x00];

    fn v2_record(record_len: u32, fnl: u16, fno: u16, name: &[u8], buf_len: usize) -> Vec<u8> {
        let mut b = vec![0u8; buf_len];
        b[0..4].copy_from_slice(&record_len.to_le_bytes());
        b[4..6].copy_from_slice(&2u16.to_le_bytes());
        b[56..58].copy_from_slice(&fnl.to_le_bytes());
        b[58..60].copy_from_slice(&fno.to_le_bytes());
        let ns = fno as usize;
        b[ns..ns + name.len()].copy_from_slice(name);
        b
    }

    fn v3_record(record_len: u32, fnl: u16, fno: u16, name: &[u8], buf_len: usize) -> Vec<u8> {
        let mut b = vec![0u8; buf_len];
        b[0..4].copy_from_slice(&record_len.to_le_bytes());
        b[4..6].copy_from_slice(&3u16.to_le_bytes());
        b[72..74].copy_from_slice(&fnl.to_le_bytes());
        b[74..76].copy_from_slice(&fno.to_le_bytes());
        let ns = fno as usize;
        b[ns..ns + name.len()].copy_from_slice(name);
        b
    }

    #[test]
    fn journal_recovers_from_zero_length_nonzero_header() {
        let mut b = vec![0u8; 8];
        b[4..6].copy_from_slice(&2u16.to_le_bytes());
        b.extend(v2_record(64, 4, 60, &AB, 64));
        let mut names = Vec::new();
        let stats = parse_usn_bytes(&b, |r| {
            names.push(r.name);
            Ok(())
        }, |_, _| {}).expect("journal parses");
        assert_eq!(names, vec!["AB".to_string()]);
        assert_eq!(stats.parsed, 1);
        assert_eq!(stats.skipped, 1);
    }

    #[test]
    fn journal_skips_sparse_padding_without_counting_corruption() {
        let record = v2_record(64, 4, 60, &AB, 64);
        let mut b = record.clone();
        b.extend(vec![0u8; 4096]);
        b.extend(record);
        let stats = parse_usn_bytes(&b, |_| Ok(()), |_, _| {}).expect("journal parses");
        assert_eq!(stats.parsed, 2);
        assert_eq!(stats.skipped, 0);
    }

    #[test]
    fn v2_parses_valid_record() {
        let b = v2_record(64, 4, 60, &AB, 64);
        let r = parse_usn_v2(&b, 0, 64).expect("valid v2");
        assert_eq!(r.name, "AB");
    }

    #[test]
    fn v2_rejects_name_beyond_record() {
        // Name would extend past record_len (62) into the next record, though the
        // buffer itself is large enough — must be rejected, not misparsed.
        let b = v2_record(62, 8, 60, &AB, 128);
        assert!(parse_usn_v2(&b, 0, 62).is_err());
    }

    #[test]
    fn v3_rejects_record_len_below_header() {
        // record_len 70 < 76-byte V3 header. Buffer is large so only the
        // record_len gate can trigger the rejection.
        let b = v3_record(70, 0, 76, &[], 128);
        assert!(parse_usn_v3(&b, 0, 70).is_err());
    }

    #[test]
    fn v3_parses_valid_record() {
        let b = v3_record(80, 4, 76, &AB, 80);
        let r = parse_usn_v3(&b, 0, 80).expect("valid v3");
        assert_eq!(r.name, "AB");
    }
}
