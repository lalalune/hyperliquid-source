//! Diagnostic image of the four output words used by #115 RPC Bytes visitors.
//! Addresses are symbolic ELF VAs or caller labels, never dereferenced.
#![forbid(unsafe_code)]
use super::{decode_into, DecodeError};

/// Project a valid Vec descriptor. For spare capacity, shared_address labels
/// a successful 24-byte allocation and the return value gives its contents.
pub fn write_buffer(
    out: &mut [u64; 4],
    [capacity, data, length]: [u64; 3],
    shared_address: u64,
) -> Option<[u64; 3]> {
    if length != capacity {
        *out = [0x6404008, data, length, shared_address];
        return Some([data, capacity, 1]);
    }
    *out = if capacity == 0 {
        [0x6403fc0, 1, 0, 0]
    } else {
        let table = if data & 1 == 0 { 0x64040e8 } else { 0x64040c0 };
        [table, data, length, data | 1]
    };
    None
}

/// error_address labels the custom error returned by the string visitor's
/// formatter. Keep the returned Vec alive and unchanged to inspect its address.
pub fn string_buffer(
    text: &[u8],
    out: &mut [u64; 4],
    error_address: u64,
) -> Result<Vec<u8>, DecodeError> {
    let mut slot = [0; 24];
    match decode_into(text, &mut slot) {
        Ok(bytes) => {
            // The hex decoder reports exact capacity, including empty success.
            let words =
                std::array::from_fn(|i| u64::from_le_bytes(slot[i * 8..][..8].try_into().unwrap()));
            assert_eq!(words[0], words[2]);
            write_buffer(out, words, 0);
            Ok(bytes)
        }
        Err(error) => {
            out[..2].copy_from_slice(&[0, error_address]);
            Err(error)
        }
    }
}

/// Successful sequence output. Keep bytes unchanged while examining out.
/// The optional record is the contents at the supplied shared_address label.
#[derive(Debug)]
pub struct ArrayBuffer {
    pub bytes: Vec<u8>,
    pub shared: Option<[u64; 3]>,
}

/// First item failure and the size passed to the release helper, if called.
#[derive(Debug)]
pub struct ItemFailure {
    pub error_address: u64,
    pub released: Option<usize>,
}

/// #115 sequence visitor after item parsing. An Err carries the parser's
/// error pointer label. End of iteration represents the closing delimiter.
/// As in the target, no size hint is used and allocation must succeed.
pub fn array_buffer(
    items: impl IntoIterator<Item = Result<u8, u64>>,
    out: &mut [u64; 4],
    shared_address: u64,
) -> Result<ArrayBuffer, ItemFailure> {
    let mut bytes = Vec::new();
    for item in items {
        match item {
            Ok(byte) => bytes.push(byte),
            Err(error_address) => {
                out[..2].copy_from_slice(&[0, error_address]);
                return Err(ItemFailure {
                    error_address,
                    released: (bytes.capacity() != 0).then_some(bytes.capacity()),
                });
            }
        }
    }
    // The pinned toolchain's Vec<u8> growth is checked against both helper FDEs.
    let descriptor = [
        bytes.capacity() as u64,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
    ];
    let shared = write_buffer(out, descriptor, shared_address);
    Ok(ArrayBuffer { bytes, shared })
}
