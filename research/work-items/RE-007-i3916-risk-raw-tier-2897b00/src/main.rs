// SPDX-License-Identifier: MIT
//! RE-007 #3916. Node 115 RawMarginTier MessagePack writer.
#![forbid(unsafe_code)]
use rmp::encode::{write_str, write_uint};
use rmp_serde::encode::Error;
use std::{cell::Cell, hint::black_box};

#[repr(C)]
pub struct Writer {
    buf: Vec<u8>,
    // Only the flag at +27 is observed in this FDE.
    config: [u8; 3],
    named: bool,
}

#[repr(C)]
pub struct RawMarginTier {
    // Preserve the load after the first key write.
    pub lower_bound: Cell<u64>,
    pub max_leverage: u8,
}

// The out-of-line newtype serializer checks rmp-serde's extension sentinel
// before taking the plain unsigned byte path.
#[inline(never)]
fn serialize_byte(s: &mut Writer, name: &'static str, value: &u8) -> Result<(), Error> {
    if name == "_ExtStruct" {
        return Err(Error::InvalidDataModel("expected tuple"));
    }
    write_uint(&mut s.buf, u64::from(*value))?;
    Ok(())
}

#[inline(never)]
pub fn encode(v: &RawMarginTier, s: &mut Writer) -> Result<(), Error> {
    if s.named {
        rmp::encode::write_map_len(&mut s.buf, 2)?;
    } else {
        rmp::encode::write_array_len(&mut s.buf, 2)?;
    }
    // Both field guards compare the flag byte with one.
    if u8::from(s.named) == 1 {
        write_str(&mut s.buf, "lowerBound")?;
    }
    write_uint(&mut s.buf, v.lower_bound.get())?;
    let max = &v.max_leverage;
    if u8::from(s.named) == 1 {
        write_str(&mut s.buf, "maxLeverage")?;
    }
    serialize_byte(s, "MaxLeverage", max)?;
    Ok(())
}

fn main() {
    // Preserve separate calls and the shared reserve ABI across element sizes.
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
    black_box(write_uint::<Vec<u8>> as fn(&mut Vec<u8>, u64) -> _);
    black_box(serialize_byte as fn(_, _, _) -> _);
    black_box(encode as fn(_, _) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;

    fn writer(named: bool) -> Writer {
        Writer {
            buf: Vec::new(),
            config: [0; 3],
            named,
        }
    }

    #[test]
    fn layout_and_key_order() {
        assert_eq!(std::mem::offset_of!(Writer, named), 27);
        assert_eq!(std::mem::offset_of!(RawMarginTier, max_leverage), 8);
        assert_eq!(std::mem::size_of::<RawMarginTier>(), 16);
        let mut s = writer(true);
        let tier = RawMarginTier {
            lower_bound: Cell::new(256),
            max_leverage: 128,
        };
        encode(&tier, &mut s).unwrap();
        assert_eq!(
            s.buf,
            b"\x82\xaalowerBound\xcd\x01\x00\xabmaxLeverage\xcc\x80"
        );
    }

    #[test]
    fn boundary_values_match_derived_serde() {
        #[derive(Serialize)]
        struct MaxLeverage(u8);
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Row {
            lower_bound: u64,
            max_leverage: MaxLeverage,
        }

        for named in [false, true] {
            let mut s = writer(named);
            for bound in [
                0,
                127,
                128,
                255,
                256,
                65535,
                65536,
                u32::MAX as u64,
                1 << 32,
                u64::MAX,
            ] {
                for max in [0, 1, 127, 128, 255] {
                    let start = s.buf.len();
                    encode(
                        &RawMarginTier {
                            lower_bound: Cell::new(bound),
                            max_leverage: max,
                        },
                        &mut s,
                    )
                    .unwrap();
                    let row = Row {
                        lower_bound: bound,
                        max_leverage: MaxLeverage(max),
                    };
                    let expected = if named {
                        rmp_serde::to_vec_named(&row)
                    } else {
                        rmp_serde::to_vec(&row)
                    };
                    assert_eq!(&s.buf[start..], expected.unwrap());
                }
            }
        }
    }

    #[test]
    fn extension_requires_tuple() {
        let mut s = writer(false);
        assert!(matches!(
            serialize_byte(&mut s, "_ExtStruct", &1),
            Err(Error::InvalidDataModel("expected tuple"))
        ));
        assert!(s.buf.is_empty());
    }
}
