#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room `#![forbid(unsafe_code)]` reconstruction of Node `#115` first-party `evm` (`#3918`)
//! `rmp_serde` `SerializeStruct::serialize_field::<Option<SendToEvmData>>` (`"send_to_evm_data"`)
//! across CGUs 1–3 (`0x233aa80`, `0x391ae30`, `0x5b688a0` — `278 B × 3 = 834 B`, `0` non-reloc diffs).

use std::hint::black_box;
use std::num::NonZeroUsize;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

pub enum ValueWriteError {
    InvalidMarkerWrite(std::io::Error),
    InvalidDataWrite(std::io::Error),
}

pub enum RmpError {
    InvalidValueWrite(ValueWriteError),
    UnknownLength,
    InvalidDataModel(&'static str),
    DepthLimitExceeded,
    Syntax(String),
}

#[repr(C)]
pub struct VecSerializer {
    pub wr: Vec<u8>,
    pub depth: u16,
    pub is_human_readable: bool,
    pub is_named: bool,
    pub bytes_mode: u8,
}

#[repr(C)]
pub struct NonZeroTagStruct {
    pub tag: NonZeroUsize,
    pub rest: [u64; 10],
}

mod m2 {
    use super::*;

    #[inline(never)]
    pub fn ser_nz_struct(val: &NonZeroTagStruct, ser: &mut VecSerializer) -> Result<(), RmpError> {
        black_box((val, ser));
        if black_box(false) {
            Err(RmpError::UnknownLength)
        } else {
            Ok(())
        }
    }
}

mod m1 {
    use super::m2::ser_nz_struct;
    use super::*;

    #[inline(always)]
    fn push_byte(ser: &mut VecSerializer, b: u8) {
        ser.wr.extend_from_slice(&[b]);
    }

    #[inline(always)]
    fn push_fixstr(ser: &mut VecSerializer, s: &str) {
        ser.wr.extend_from_slice(&[0xa0 | (s.len() as u8)]);
        ser.wr.extend_from_slice(s.as_bytes());
    }

    #[inline(never)]
    pub fn sf_send_to_evm_data(
        ser: &mut VecSerializer,
        val: &Option<NonZeroTagStruct>,
    ) -> Result<(), RmpError> {
        if ser.is_named {
            push_fixstr(ser, "send_to_evm_data");
        }
        match val {
            Some(v) => ser_nz_struct(v, ser),
            None => {
                push_byte(ser, 0xc0);
                Ok(())
            }
        }
    }

    #[inline(never)]
    pub fn call_all(
        ser: &mut VecSerializer,
        os: &Option<NonZeroTagStruct>,
    ) -> Result<(), RmpError> {
        sf_send_to_evm_data(ser, black_box(os))
    }
}

fn main() {
    let f_nz: fn(&NonZeroTagStruct, &mut VecSerializer) -> Result<(), RmpError> = m2::ser_nz_struct;
    black_box(f_nz);

    let mut ser = VecSerializer {
        wr: Vec::new(),
        depth: 0,
        is_human_readable: false,
        is_named: true,
        bytes_mode: 0,
    };
    let os = Some(NonZeroTagStruct {
        tag: NonZeroUsize::new(1).expect("non-zero"),
        rest: [0; 10],
    });
    let _ = black_box(m1::call_all(&mut ser, &os));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_ser(is_named: bool) -> VecSerializer {
        VecSerializer {
            wr: Vec::new(),
            depth: 0,
            is_human_readable: false,
            is_named,
            bytes_mode: 0,
        }
    }

    #[test]
    fn none_named_writes_fixstr_key_and_nil_marker() {
        let mut ser = new_ser(true);
        assert!(m1::sf_send_to_evm_data(&mut ser, &None).is_ok());
        let mut expected = vec![0xa0 | 16];
        expected.extend_from_slice(b"send_to_evm_data");
        expected.push(0xc0);
        assert_eq!(ser.wr, expected);
    }

    #[test]
    fn none_compact_writes_only_nil_marker() {
        let mut ser = new_ser(false);
        assert!(m1::sf_send_to_evm_data(&mut ser, &None).is_ok());
        assert_eq!(ser.wr, vec![0xc0]);
    }

    #[test]
    fn some_named_writes_fixstr_key_only_before_delegating() {
        let mut ser = new_ser(true);
        let val = Some(NonZeroTagStruct {
            tag: NonZeroUsize::new(1).expect("non-zero"),
            rest: [7; 10],
        });
        assert!(m1::sf_send_to_evm_data(&mut ser, &val).is_ok());
        let mut expected = vec![0xa0 | 16];
        expected.extend_from_slice(b"send_to_evm_data");
        assert_eq!(ser.wr, expected);
    }

    #[test]
    fn some_compact_writes_nothing_before_delegating() {
        let mut ser = new_ser(false);
        let val = Some(NonZeroTagStruct {
            tag: NonZeroUsize::new(42).expect("non-zero"),
            rest: [0; 10],
        });
        assert!(m1::sf_send_to_evm_data(&mut ser, &val).is_ok());
        assert!(ser.wr.is_empty());
    }

    #[test]
    fn option_niche_layout_matches_node115_send_to_evm_data() {
        assert_eq!(
            std::mem::size_of::<Option<NonZeroTagStruct>>(),
            std::mem::size_of::<NonZeroTagStruct>()
        );
        assert_eq!(std::mem::size_of::<VecSerializer>(), 32);
    }
}
