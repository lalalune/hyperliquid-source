//! VaultChange written by rmp-serde, in the owned struct-map form and through to_vec_named.
//!
//! In the node each of the two writers shares a codegen unit with other records that write bool and
//! Option<bool> fields under other keys (0x4d7e5d0, 0x4d73bb0, 0x4d74060), so the bool field writer
//! keeps the key as an argument. The Company trait stands in for those records. It is implemented for
//! VaultChange only so that rustc places its instances in the same unit as VaultChange::serialize;
//! it is a build device, not a claim about the node's types.
use node115_alt_trading_action_serialize::vote_global::VaultChange;
use rmp_serde::{encode::Error, Serializer};
use serde::ser::SerializeStruct;
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

trait Company {
    fn company<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error>;
}
impl Company for VaultChange {
    fn company<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Company", 10)?;
        st.serialize_field("b", &self.c)?;
        st.serialize_field("e", &self.c)?;
        st.serialize_field("f", &self.c)?;
        st.serialize_field("g", &self.c)?;
        st.serialize_field("h", &self.c)?;
        st.serialize_field("i", &self.c)?;
        st.serialize_field("closed", &self.p)?;
        st.serialize_field("y", &self.a)?;
        st.serialize_field("open", &self.p)?;
        st.serialize_field("t", &self.w)?;
        st.end()
    }
}

fn owned(value: &VaultChange) -> Result<[Vec<u8>; 2], Error> {
    let mut s = Serializer::new(Vec::new()).with_struct_map();
    value.serialize(&mut s)?;
    let mut t = Serializer::new(Vec::new()).with_struct_map();
    value.company(&mut t)?;
    Ok([s.into_inner(), t.into_inner()])
}
fn named(value: &VaultChange) -> Result<[Vec<u8>; 2], Error> {
    struct C<'a>(&'a VaultChange);
    impl Serialize for C<'_> {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            self.0.company(s)
        }
    }
    Ok([rmp_serde::to_vec_named(value)?, rmp_serde::to_vec_named(&C(value))?])
}

fn main() {
    black_box(owned as fn(&_) -> _);
    black_box(named as fn(&_) -> _);
}
