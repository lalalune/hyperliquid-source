#[inline(never)]
fn encode<S: serde::Serializer>(output: &mut [u8], bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if bytes.len() > output.len().saturating_sub(2) / 2 {
        return Err(serde::ser::Error::custom("short buffer"));
    }
    node115_alt_trading_action_serialize::hex::serialize_raw(output, bytes, s)
}
pub struct Fixed<const N: usize, const M: usize>(pub [u8; N]);
pub type Address = Fixed<20, 42>;
impl<const N: usize, const M: usize> Serialize for Fixed<N, M> {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0; M];
        encode(&mut text, &self.0, s)
    }
}
use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Cancel {
    cloid: Fixed<16, 34>,
    asset: u32,
}
impl Serialize for Cancel {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut m = s.serialize_struct("CancelByCloid", 2)?;
        m.serialize_field("asset", &{ self.asset })?;
        m.serialize_field("cloid", &self.cloid)?;
        m.end()
    }
}
type Pretty<'a> =
    &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
fn main() {
    use serde::ser::SerializeMap;
    type Map<'a> =
        serde_json::ser::Compound<'a, &'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
    black_box(Map::serialize_key::<str> as fn(_, _) -> _);
    black_box(Map::serialize_entry::<str, u64> as fn(_, _, _) -> _);
    black_box(Pretty::collect_seq::<&Vec<Cancel>> as fn(_, _) -> _);
    black_box(encode::<Pretty> as fn(_, _, _) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
