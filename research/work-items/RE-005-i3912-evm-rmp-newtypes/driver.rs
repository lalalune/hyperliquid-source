#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod payload {
    use super::*;
    // Model the four observed words. Only the slice pointer and length are used.
    pub struct EvmBytes {
        pub bytes: Vec<u8>,
        pub shared: usize,
    }
    #[inline(never)]
    fn prefixed(b: &[u8]) -> String {
        const_hex::encode_prefixed(b)
    }
    impl Serialize for EvmBytes {
        #[inline(always)]
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            if serializer.is_human_readable() {
                serializer.serialize_str(&prefixed(&self.bytes))
            } else {
                serializer.serialize_bytes(&self.bytes)
            }
        }
    }
    #[derive(Serialize)]
    pub struct Unvalidated<T>(T);
    #[derive(Serialize)]
    pub struct EvmRawTxAction {
        pub data: Unvalidated<EvmBytes>,
    }
}
use payload::EvmRawTxAction;
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
// Only the EvmRawTx path is compared. Other keeps the variant tag dynamic.
pub enum Action {
    EvmRawTx(EvmRawTxAction),
    Other(String),
}
fn owned<T: Serialize>(a: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}
// Keep shared length, string and reserve routines live across instantiations.
fn main() {
    black_box(rmp::encode::write_map_len::<&mut Vec<u8>> as fn(_, _) -> _);
    black_box(rmp::encode::write_array_len::<&mut Vec<u8>> as fn(_, _) -> _);
    black_box(owned::<Action> as fn(&Action) -> _);
    black_box(rmp_serde::to_vec_named::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
    black_box(rmp::encode::write_str::<Vec<u8>> as fn(_, _) -> _);
    black_box(rmp::encode::write_str::<&mut Vec<u8>> as fn(_, _) -> _);
}
