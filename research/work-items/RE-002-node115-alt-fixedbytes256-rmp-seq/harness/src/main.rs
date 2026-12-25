use serde::Deserialize;
use std::fmt;
use serde::de::{self, Deserializer, Visitor};
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AlloyFixedBytes<const N: usize>(pub [u8; N]);
impl<const N: usize> Default for AlloyFixedBytes<N> { fn default() -> Self { Self([0u8; N]) } }

pub type AlloyAddress = AlloyFixedBytes<20>;
pub type AlloyB256 = AlloyFixedBytes<32>;

impl<'de, const N: usize> Deserialize<'de> for AlloyFixedBytes<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FixedVisitor<const N: usize>;
        impl<'de, const N: usize> Visitor<'de> for FixedVisitor<N> {
            type Value = AlloyFixedBytes<N>;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{} bytes, represented as a hex string of length {}, an array of u8, or raw bytes", N, N * 2)
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                let arr: [u8; N] = v.try_into().map_err(de::Error::custom)?;
                Ok(AlloyFixedBytes(arr))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let len_error = |i| de::Error::invalid_length(i, &format!("exactly {N} bytes").as_str());
                let mut bytes = [0u8; N];
                for (i, byte) in bytes.iter_mut().enumerate() {
                    *byte = seq.next_element()?.ok_or_else(|| len_error(i))?;
                }
                if let Ok(Some(_)) = seq.next_element::<u8>() {
                    return Err(len_error(N + 1));
                }
                Ok(AlloyFixedBytes(bytes))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let s = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")).unwrap_or(v);
                if s.len() != N * 2 { return Err(de::Error::custom("invalid hex length")); }
                let mut out = [0u8; N];
                for i in 0..N {
                    out[i] = u8::from_str_radix(&s[2*i..2*i+2], 16).map_err(de::Error::custom)?;
                }
                Ok(AlloyFixedBytes(out))
            }
        }
        if deserializer.is_human_readable() {
            deserializer.deserialize_any(FixedVisitor::<N>)
        } else {
            deserializer.deserialize_bytes(FixedVisitor::<N>)
        }
    }
}

#[inline(never)]
pub fn d32(b: &[u8]) -> Option<AlloyFixedBytes<32>> { rmp_serde::from_slice(b).ok() }
#[inline(never)]
pub fn d20(b: &[u8]) -> Option<AlloyFixedBytes<20>> { rmp_serde::from_slice(b).ok() }
#[inline(never)]
pub fn d256(b: &[u8]) -> Option<AlloyFixedBytes<256>> { rmp_serde::from_slice(b).ok() }
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    std::hint::black_box(alt_fixedbytes_seq::byte as fn(&[u8]) -> Result<u8, rmp_serde::decode::Error>);
    let v: Vec<u8> = std::hint::black_box(vec![1, 2, 3]);
    std::hint::black_box(d32(&v).map(|x| x.0[0]));
    std::hint::black_box(d20(&v).map(|x| x.0[0]));
    std::hint::black_box(d256(&v).map(|x| x.0[0]));
}
