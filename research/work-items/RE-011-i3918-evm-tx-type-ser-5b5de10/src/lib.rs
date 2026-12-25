// SPDX-License-Identifier: MIT
// Independent clean-room reconstruction of Node #115 VA 0x5b5de10..0x5b5dfde (462 B):
// `<EvmTxType as serde_core::ser::Serialize>::serialize` for compact JSON `&mut Vec<u8>`.
#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

use serde::Serialize;
use std::hint::black_box;

/// Five Ethereum transaction types serialized by name in compact JSON (`0x5b5de10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum EvmTxType {
    Legacy,
    Eip2930,
    Eip1559,
    Eip4844,
    Eip7702,
}

/// Negative control: renamed variant changes emitted rodata string length and codegen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum EvmTxTypeControlRenamed {
    Legacy,
    Eip2930,
    Eip1559,
    Eip4844,
    Eip7702Extra,
}

#[inline(never)]
pub fn ser_json_mut_vec_1<T: Serialize>(v: &T) -> Vec<u8> {
    let mut out = Vec::new();
    let mut s = serde_json::Serializer::new(&mut out);
    let _ = black_box(v.serialize(&mut s));
    out
}

#[inline(never)]
pub fn ser_json_mut_vec_2<T: Serialize>(v: &T) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = black_box(serde_json::to_writer(&mut out, v));
    out
}

fn exercise_one<T: Serialize>() {
    if let Some(v) = black_box(None::<T>) {
        let _ = black_box(ser_json_mut_vec_1(black_box(&v)));
        let _ = black_box(ser_json_mut_vec_2(black_box(&v)));
    }
}

pub fn run() {
    exercise_one::<EvmTxType>();
    exercise_one::<Vec<EvmTxType>>();
    exercise_one::<Option<EvmTxType>>();
    exercise_one::<EvmTxTypeControlRenamed>();
    exercise_one::<Vec<EvmTxTypeControlRenamed>>();
    exercise_one::<alloy_primitives::Log>();
    exercise_one::<Vec<alloy_primitives::Log>>();
}

macro_rules! grow {
    ($($m:ident $t:ty),*) => {
        $(pub mod $m {
            #[inline(never)]
            pub fn push(v: &mut Vec<$t>, x: $t) {
                v.push(x);
                v.reserve(std::hint::black_box(3));
            }
        })*
    };
}
mod grow {
    grow!(b1 u8, b2 u16, b4 u32, b8 u64, b16 [u64; 2], b24 [u64; 3], b32 [u64; 4]);
}
pub fn grow_all() {
    grow::b1::push(black_box(&mut vec![]), 1);
    grow::b2::push(black_box(&mut vec![]), 1);
    grow::b4::push(black_box(&mut vec![]), 1);
    grow::b8::push(black_box(&mut vec![]), 1);
    grow::b16::push(black_box(&mut vec![]), [1; 2]);
    grow::b24::push(black_box(&mut vec![]), [1; 3]);
    grow::b32::push(black_box(&mut vec![]), [1; 4]);
}
#[used]
static KEEP: fn() = grow_all;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_all_five_tx_types_as_exact_compact_json_strings() {
        let cases = [
            (EvmTxType::Legacy, r#""Legacy""#),
            (EvmTxType::Eip2930, r#""Eip2930""#),
            (EvmTxType::Eip1559, r#""Eip1559""#),
            (EvmTxType::Eip4844, r#""Eip4844""#),
            (EvmTxType::Eip7702, r#""Eip7702""#),
        ];
        for (ty, expected) in cases {
            assert_eq!(ser_json_mut_vec_1(&ty), expected.as_bytes());
            assert_eq!(ser_json_mut_vec_2(&ty), expected.as_bytes());
        }
    }

    #[test]
    fn serializes_vec_and_option_roundtrip() {
        let all = vec![
            EvmTxType::Legacy,
            EvmTxType::Eip2930,
            EvmTxType::Eip1559,
            EvmTxType::Eip4844,
            EvmTxType::Eip7702,
        ];
        assert_eq!(
            String::from_utf8(ser_json_mut_vec_1(&all)).unwrap(),
            r#"["Legacy","Eip2930","Eip1559","Eip4844","Eip7702"]"#
        );
        assert_eq!(
            String::from_utf8(ser_json_mut_vec_2(&None::<EvmTxType>)).unwrap(),
            "null"
        );
    }

    #[test]
    fn negative_control_variant_differs() {
        assert_ne!(
            ser_json_mut_vec_1(&EvmTxType::Eip7702),
            ser_json_mut_vec_1(&EvmTxTypeControlRenamed::Eip7702Extra)
        );
    }
}
