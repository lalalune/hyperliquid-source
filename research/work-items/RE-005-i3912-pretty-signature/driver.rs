use serde::{ser::SerializeMap, Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod inner {
    use super::*;
    #[inline(never)]
    pub fn encode<S: Serializer>(out: &mut [u8], data: &[u8], s: S) -> Result<S::Ok, S::Error> {
        if data.len() > (out.len().saturating_sub(2)) / 2 {
            return Err(serde::ser::Error::custom("short buffer"));
        }
        node115_alt_trading_action_serialize::hex::serialize_uint(out, data, s)
    }

    pub struct Scalar([u64; 4]);
    impl Serialize for Scalar {
        #[inline(always)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut buf = [0; 66];
            let mut data = [0; 32];
            for (dst, src) in data.chunks_exact_mut(8).zip(self.0.iter().rev()) {
                dst.copy_from_slice(&src.to_be_bytes());
            }
            encode(&mut buf, &data, s)
        }
    }
    pub struct Signature {
        pub r: Scalar,
        pub s: Scalar,
        pub v: u8,
    }
    #[inline(never)]
    pub fn write_byte<M: SerializeMap>(m: &mut M, key: &str, v: &u8) -> Result<(), M::Error> {
        m.serialize_entry(key, v)
    }
    impl Signature {
        #[inline(never)]
        pub fn serialize<'a>(
            &self,
            s: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>,
        ) -> Result<(), serde_json::Error> {
            let mut m = s.serialize_struct("Signature", 3)?;
            serde::ser::SerializeStruct::serialize_field(&mut m, "r", &self.r)?;
            serde::ser::SerializeStruct::serialize_field(&mut m, "s", &self.s)?;
            write_byte(&mut m, "v", &self.v)?;
            serde::ser::SerializeStruct::end(m)
        }
    }
    pub type Pretty<'a> =
        &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
}
use inner::*;
fn main() {
    black_box(encode::<Pretty> as fn(_, _, _) -> _);
    black_box(write_byte::<<Pretty as Serializer>::SerializeMap> as fn(_, _, _) -> _);
    black_box(Signature::serialize as fn(_, _) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
