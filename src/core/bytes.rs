//! Shared little-endian byte readers and UTF-16LE decoding used by all parsers.
//!
//! The `read_*_le` helpers index directly and assume the caller has already
//! bounds-checked the slice (`offset + N <= data.len()`); the parsers guard
//! every read before calling these.

/// Read a little-endian `u16` at `offset`. Caller ensures `offset + 2 <= data.len()`.
#[inline(always)]
pub fn read_u16_le(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

/// Read a little-endian `u32` at `offset`. Caller ensures `offset + 4 <= data.len()`.
#[inline(always)]
pub fn read_u32_le(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

/// Read a little-endian `u64` at `offset`. Caller ensures `offset + 8 <= data.len()`.
#[inline(always)]
pub fn read_u64_le(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

/// Read a little-endian `i64` at `offset`. Caller ensures `offset + 8 <= data.len()`.
#[inline(always)]
pub fn read_i64_le(data: &[u8], offset: usize) -> i64 {
    i64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

/// Decode UTF-16LE bytes to a `String`, avoiding an intermediate `Vec` for the
/// common case of short strings (<= 128 chars covers virtually all file names).
pub fn decode_utf16le(data: &[u8]) -> String {
    let char_count = data.len() / 2;
    if char_count <= 128 {
        let mut buf = [0u16; 128];
        for (i, chunk) in data.chunks_exact(2).enumerate() {
            buf[i] = u16::from_le_bytes([chunk[0], chunk[1]]);
        }
        String::from_utf16_lossy(&buf[..char_count])
    } else {
        let u16s: Vec<u16> = data
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_little_endian() {
        let d = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(read_u16_le(&d, 0), 0x0201);
        assert_eq!(read_u32_le(&d, 0), 0x0403_0201);
        assert_eq!(read_u64_le(&d, 0), 0x0807_0605_0403_0201);
        assert_eq!(read_i64_le(&d, 0), 0x0807_0605_0403_0201);
    }

    #[test]
    fn decodes_utf16le() {
        // "AB" in UTF-16LE
        assert_eq!(decode_utf16le(&[0x41, 0x00, 0x42, 0x00]), "AB");
        assert_eq!(decode_utf16le(&[]), "");
    }
}
