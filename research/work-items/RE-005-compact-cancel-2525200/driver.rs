use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Compact<'a> = serde_json::Serializer<&'a mut Vec<u8>>;
struct Asset(u32);
impl Serialize for Asset {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u32(self.0)
    }
}
struct Oid(u64);
impl Serialize for Oid {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0)
    }
}
struct Cancel {
    a: Asset,
    o: Oid,
}
impl Serialize for Cancel {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_struct("Cancel", 2)?;
        m.serialize_field("a", &self.a)?;
        m.serialize_field("o", &self.o)?;
        m.end()
    }
}
#[inline(never)]
fn records(s: &mut Compact, v: &Vec<Cancel>) -> serde_json::Result<()> {
    v.serialize(s)
}
fn main() {
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
    black_box(records as fn(_, _) -> _);
    black_box(client as fn(_, _) -> _);
    black_box(encode_hex::<&mut Compact> as fn(_, _, _) -> _);
    black_box(serde_json::ser::Compound::<'_,&mut Vec<u8>,serde_json::ser::CompactFormatter>::asset_field::<Asset> as fn(_,_,_) -> _);
}
struct CancelByCloid {
    asset: Asset,
    cloid: Cloid,
}
struct Cloid([u8; 16]);
impl Serialize for CancelByCloid {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_struct("CancelByCloid", 2)?;
        m.serialize_field("asset", &self.asset)?;
        m.serialize_field("cloid", &self.cloid)?;
        m.end()
    }
}
#[inline(never)]
fn encode_hex<S: Serializer>(out: &mut [u8], id: &[u8], s: S) -> Result<S::Ok, S::Error> {
    let alphabet = b"0123456789abcdef";
    out[..2].copy_from_slice(b"0x");
    for (pair, &byte) in out[2..].chunks_exact_mut(2).zip(id) {
        pair[0] = alphabet[(byte >> 4) as usize];
        pair[1] = alphabet[(byte & 15) as usize];
    }
    s.serialize_str(std::str::from_utf8(out).unwrap())
}
impl Serialize for Cloid {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        encode_hex(&mut [0; 34], &self.0, s)
    }
}
#[inline(never)]
fn client(s: &mut Compact, v: &Vec<CancelByCloid>) -> serde_json::Result<()> {
    v.serialize(s)
}
