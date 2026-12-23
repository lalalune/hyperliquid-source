// The value model uses a stride witness adapted from RE-009-node115-abci-owned-vec-l1map.
// Its fields do not purport to encode the target payload.
#![forbid(unsafe_code)]

pub use base_l1map::L1Map;
use serde::ser::SerializeStruct;
use serde::Serialize;

pub struct BigVal<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for BigVal<N> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("BV", 5)?;
        st.serialize_field("a", &self.0[0])?;
        st.serialize_field("b", &self.0[1])?;
        st.serialize_field("c", &self.0[2])?;
        st.serialize_field("d", &self.0[3])?;
        st.serialize_field("e", &self.0[4])?;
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

pub struct TimeTable {
    pub ntt: L1Map<u64, BigVal<18>>,
}
pub struct StakingLinks {
    pub user_to_staking_link2: L1Map<[u8; 20], [u8; 21]>,
}
impl Serialize for StakingLinks {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut row = s.serialize_struct("StakingLinks", 1)?;
        row.serialize_field("user_to_staking_link2", &self.user_to_staking_link2)?;
        row.end()
    }
}

impl Serialize for TimeTable {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut row = s.serialize_struct("TimeTable", 1)?;
        row.serialize_field("ntt", &self.ntt)?;
        row.end()
    }
}
