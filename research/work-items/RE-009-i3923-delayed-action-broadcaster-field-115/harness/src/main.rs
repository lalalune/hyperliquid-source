// MIT. node #115 0x3d31750: rmp_serde Compound::serialize_field for the DelayedAction field "broadcaster".
// The field's type is an externally tagged enum with variants Evm (32 bytes, alloy FixedBytes<32>) and
// Broadcaster (20 bytes, primitive-types H160). HBc is a build device (see README): eight users of the field
// writer keep it out of line, as the node's one large DelayedAction serializer does.
#![forbid(unsafe_code)]
use serde::Serialize;
use std::hint::black_box;
#[derive(Serialize)]
pub enum Bc {
    Evm(alloy_primitives::B256),
    Broadcaster(primitive_types::H160),
}
pub struct HBc { pub v0: Bc, pub v1: Bc, pub v2: Bc, pub v3: Bc, pub v4: Bc, pub v5: Bc, pub v6: Bc, pub v7: Bc }
impl Serialize for HBc {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("HBc", 8)?;
        st.serialize_field("broadcaster", &self.v0)?;
        st.serialize_field("broadcaster", &self.v1)?;
        st.serialize_field("broadcaster", &self.v2)?;
        st.serialize_field("broadcaster", &self.v3)?;
        st.serialize_field("broadcaster", &self.v4)?;
        st.serialize_field("broadcaster", &self.v5)?;
        st.serialize_field("broadcaster", &self.v6)?;
        st.serialize_field("broadcaster", &self.v7)?;
        st.end()
    }
}
#[inline(never)]
pub fn w1<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> { rmp_serde::to_vec_named(v) }
#[inline(never)]
pub fn w2<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> { rmp_serde::to_vec(v) }
fn mk(i: u8) -> Bc { if i & 1 == 0 { Bc::Evm(Default::default()) } else { Bc::Broadcaster(Default::default()) } }
fn main() {
    let x = black_box(HBc { v0: mk(0), v1: mk(1), v2: mk(2), v3: mk(3), v4: mk(4), v5: mk(5), v6: mk(6), v7: mk(7) });
    let _ = black_box(w1(&x));
    let _ = black_box(w2(&x));
    black_box(HBc::serialize::<&mut rmp_serde::Serializer<Vec<u8>>> as *const ());
}
