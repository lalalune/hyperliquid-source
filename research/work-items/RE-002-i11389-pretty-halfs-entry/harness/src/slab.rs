//! `struct Slab` / `enum Entry` (wire names `o` and `v`).
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

/// Slot of the order slab. `Vacant` holds the index of the next free slot; its
/// tag is the niche value 2 of the order's leading optional field.
#[derive(Serialize)]
pub enum Entry<T> {
    #[serde(rename = "v")]
    Vacant(usize),
    #[serde(rename = "o")]
    Occupied(T),
}

/// Opaque 272-byte resting orders of two distinct types. The serializers only
/// depend on the size and on the leading `Option`, whose niche is the slot tag.
macro_rules! order {
    ($name:ident, $at:expr) => {
        #[repr(C)]
        pub struct $name {
            lead: Option<u32>,
            rest: [u64; 33],
        }
        impl Serialize for $name {
            #[inline(never)]
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                let v = std::hint::black_box(self);
                let mut st = s.serialize_struct(stringify!($name), 2)?;
                st.serialize_field("lead", &v.lead)?;
                st.serialize_field("word", &v.rest[$at])?;
                st.end()
            }
        }
    };
}
order!(OrderA, 1);
order!(OrderB, 2);
