use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use serde::de::{self, Deserialize, Deserializer, SeqAccess, Unexpected, Visitor};
use std::fmt;
use std::sync::atomic::AtomicPtr;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct FixedBytes<const N: usize>(pub [u8; N]);
pub type B64 = FixedBytes<8>;
pub type B256 = FixedBytes<32>;

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}
fn hex_into(v: &str, out: &mut [u8]) -> Result<(), &'static str> {
    let v = v.strip_prefix("0x").unwrap_or(v).as_bytes();
    if v.len() != out.len() * 2 {
        return Err("invalid string length");
    }
    for (o, p) in out.iter_mut().zip(v.chunks_exact(2)) {
        *o = nibble(p[0])
            .zip(nibble(p[1]))
            .map(|(a, b)| a << 4 | b)
            .ok_or("invalid character")?;
    }
    Ok(())
}
impl<'de, const N: usize> Deserialize<'de> for FixedBytes<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FixedVisitor<const N: usize>;
        impl<'de, const N: usize> Visitor<'de> for FixedVisitor<N> {
            type Value = FixedBytes<N>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{} bytes, represented as a hex string of length {}, an array of u8, or raw bytes", N, N * 2)
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                <[u8; N]>::try_from(v)
                    .map(FixedBytes)
                    .map_err(de::Error::custom)
            }
            #[inline(never)]
            fn visit_seq<A: SeqAccess<'de>>(self, input: A) -> Result<Self::Value, A::Error> {
                let mut seq = input;
                #[inline(never)]
                fn length<E: de::Error, const N: usize>(i: usize, visitor: FixedVisitor<N>) -> E {
                    E::invalid_length(i, &visitor)
                }
                let mut bytes = [0u8; N];
                for (i, b) in bytes.iter_mut().enumerate() {
                    *b = seq
                        .next_element()?
                        .ok_or_else(|| length(i, FixedVisitor::<N>))?;
                }
                if let Ok(Some(_)) = seq.next_element::<u8>() {
                    return Err(length(N + 1, FixedVisitor::<N>));
                }
                Ok(FixedBytes(bytes))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let mut b = [0; N];
                hex_into(v, &mut b).map_err(de::Error::custom)?;
                Ok(FixedBytes(b))
            }
        }
        if deserializer.is_human_readable() {
            deserializer.deserialize_any(FixedVisitor::<N>)
        } else {
            deserializer.deserialize_bytes(FixedVisitor::<N>)
        }
    }
}
#[derive(serde::Deserialize)]
struct EvmTxHash(FixedBytes<32>);
#[inline(never)]
fn read(b: &[u8]) -> Result<EvmTxHash, rmp_serde::decode::Error> {
    EvmTxHash::deserialize(&mut rmp_serde::Deserializer::from_read_ref(b))
}
fn main() {
    black_box(wrap as fn(_) -> _);
    black_box(read as fn(_) -> _);
    black_box(std::ptr::drop_in_place::<std::io::Error>);
    black_box(std::ptr::drop_in_place::<Result<Option<u8>, rmp_serde::decode::Error>>);
}
#[inline(never)]
fn wrap(e: std::io::Error) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(e)
}
