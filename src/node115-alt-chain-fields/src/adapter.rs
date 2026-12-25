#![forbid(unsafe_code)]
//! EVM and validator field selectors with the LtHashes binary key reader.

// Preserve the standalone compiler input pinned by RE-011-alt-wire-fields.
#[path = "lib.rs"]
mod fields;
pub use fields::*;

/// Binary map keys in the LtHashes MessagePack decoder, after marker dispatch.
pub mod lt_hashes_bin {
    use super::{lt_hashes, lt_hashes::Field, DecodeError};

    #[derive(Debug, Clone, Copy)]
    #[repr(u8)]
    pub enum Marker {
        Bin8 = 0xc4,
        Bin16 = 0xc5,
        Bin32 = 0xc6,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum Truncated {
        Length,
        Payload,
    }

    /// Length reads drain a partial prefix. A borrowed key is consumed
    /// only when all its bytes are present, including for ignored keys.
    pub fn read(
        marker: Marker,
        input: &mut &[u8],
        out: &mut Result<Field, DecodeError>,
    ) -> Result<(), Truncated> {
        let width = match marker {
            Marker::Bin8 => 1,
            Marker::Bin16 => 2,
            Marker::Bin32 => 4,
        };
        let Some((prefix, rest)) = input.split_at_checked(width) else {
            *input = &input[input.len()..];
            return Err(Truncated::Length);
        };
        *input = rest;
        let len = prefix
            .iter()
            .fold(0usize, |n, &byte| (n << 8) | byte as usize);
        let (key, tail) = rest.split_at_checked(len).ok_or(Truncated::Payload)?;
        *input = tail;
        lt_hashes::read(key, len as u32, out);
        Ok(())
    }
}

#[cfg(test)]
mod binary_key_tests {
    use super::lt_hashes::Field::*;
    use super::lt_hashes_bin::{read, Marker::*, Truncated::*};
    use super::DecodeError;

    #[test]
    fn partial_prefix_drains_but_partial_payload_stays() {
        for (marker, width) in [(Bin8, 1), (Bin16, 2), (Bin32, 4)] {
            let mut out = Err(DecodeError::E1(7));
            for n in 0..width {
                let mut input = &[0xff; 3][..n];
                let end = &input[n..];
                assert_eq!(read(marker, &mut input, &mut out), Err(Length));
                assert!(std::ptr::eq(input, end));
            }
            for len in [13u32, u32::MAX] {
                let mut data = len.to_be_bytes()[4 - width..].to_vec();
                data.extend_from_slice(b"accounts_has");
                let mut input = data.as_slice();
                assert_eq!(read(marker, &mut input, &mut out), Err(Payload));
                assert!(std::ptr::eq(input, &data[width..]));
            }
            assert_eq!(out, Err(DecodeError::E1(7)));
        }
    }

    #[test]
    fn exact_borrow_and_following_byte() {
        for (marker, width) in [(Bin8, 1), (Bin16, 2), (Bin32, 4)] {
            for (key, expected) in [
                (&b"accounts_hash"[..], Accounts),
                (b"contracts_hash", Contracts),
                (b"storage_hash", Storage),
                (b"accounts_has\xff", Ignore),
                (b"", Ignore),
            ] {
                let mut data = (key.len() as u32).to_be_bytes()[4 - width..].to_vec();
                data.extend_from_slice(key);
                for tail in [0, 1] {
                    let mut input = data.as_slice();
                    let mut out = Err(DecodeError::E1(7));
                    assert_eq!(read(marker, &mut input, &mut out), Ok(()));
                    assert_eq!(out, Ok(expected));
                    assert_eq!(input, &[0xc0][..tail]);
                    data.push(0xc0);
                }
            }
        }
    }
}
