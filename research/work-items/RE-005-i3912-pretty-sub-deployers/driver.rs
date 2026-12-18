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
use node115_alt_trading_action_serialize::outcome::SubDeployerVariant;
#[repr(C)]
pub struct SetSubDeployerInput {
    #[cfg(not(swapped))]
    allowed: u8,
    variant: SubDeployerVariant,
    #[cfg(swapped)]
    allowed: u8,
    user: Address,
}
impl Serialize for SetSubDeployerInput {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut m = s.serialize_struct("SetSubDeployerInput", 3)?;
        m.serialize_field("variant", &self.variant)?;
        m.serialize_field("user", &self.user)?;
        m.serialize_field("allowed", &(self.allowed & 1 != 0))?;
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
    black_box(Pretty::collect_seq::<&Vec<SetSubDeployerInput>> as fn(_, _) -> _);
    black_box(encode::<Pretty> as fn(_, _, _) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
