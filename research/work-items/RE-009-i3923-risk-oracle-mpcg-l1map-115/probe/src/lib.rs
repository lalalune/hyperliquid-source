#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Clearinghouse oracle field "mpcg": an L1Map from u64 to a 40-byte value (node 115 risk).

pub use base_l1map::L1Map;
use serde::ser::SerializeStruct;
use serde::Serialize;

/// Stand-in for the 40-byte map value; its writer stays out of line.
pub struct BigVal<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for BigVal<N> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        let mut st = s.serialize_struct("BV", 5)?;
        st.serialize_field("a", &self.0[0])?;
        st.serialize_field("b", &self.0[1])?;
        st.serialize_field("c", &self.0[2])?;
        st.serialize_field("d", &self.0[3])?;
        st.serialize_field("e", &self.0[4])?;
        st.end()
    }
}

#[derive(Serialize)]
pub struct Mpcg(pub L1Map<u64, BigVal<5>>);

/// Eight fields with the one constant key, so the field writer is a separate function.
pub struct Holder {
    pub v0: Mpcg, pub v1: Mpcg, pub v2: Mpcg, pub v3: Mpcg,
    pub v4: Mpcg, pub v5: Mpcg, pub v6: Mpcg, pub v7: Mpcg,
}
impl Serialize for Holder {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Holder", 8)?;
        st.serialize_field("mpcg", &self.v0)?;
        st.serialize_field("mpcg", &self.v1)?;
        st.serialize_field("mpcg", &self.v2)?;
        st.serialize_field("mpcg", &self.v3)?;
        st.serialize_field("mpcg", &self.v4)?;
        st.serialize_field("mpcg", &self.v5)?;
        st.serialize_field("mpcg", &self.v6)?;
        st.serialize_field("mpcg", &self.v7)?;
        st.end()
    }
}

pub mod m1 {
    use super::*;
    #[inline(never)]
    pub fn w<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec_named(v)
    }
}
pub mod m2 {
    use super::*;
    #[inline(never)]
    pub fn w<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(v)
    }
}
