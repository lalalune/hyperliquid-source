//! The field serializers of RE-009-i3923-abci-rmp-serde-wave12 whose keys were made up for their length
//! ("u64_key_len_20_aaaaa", "u64_key_len_25_aaaaaaaaaa", "opt_len_12_a"), compiled with the field names instead.
#![forbid(unsafe_code)]
use serde::{ser::SerializeStruct, Serialize};

/// Eight fields share one key, so the per-field helper stays a function of its own, as in the wave 12 harness.
macro_rules! host {
    ($host:ident, $value:ty, $key:literal) => {
        pub struct $host(pub [$value; 8]);
        impl Serialize for $host {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                let mut st = s.serialize_struct(stringify!($host), 8)?;
                st.serialize_field($key, &self.0[0])?;
                st.serialize_field($key, &self.0[1])?;
                st.serialize_field($key, &self.0[2])?;
                st.serialize_field($key, &self.0[3])?;
                st.serialize_field($key, &self.0[4])?;
                st.serialize_field($key, &self.0[5])?;
                st.serialize_field($key, &self.0[6])?;
                st.serialize_field($key, &self.0[7])?;
                st.end()
            }
        }
    };
}

#[derive(Serialize, Clone, Copy)]
pub struct Fees(pub u64);
#[derive(Serialize, Clone, Copy)]
pub struct SpotFees(pub u64);
#[derive(Serialize, Clone, Copy)]
pub struct Expiry(pub u64);

host!(TotalFees, Fees, "total_fees_collected");
host!(TotalSpotFees, SpotFees, "total_spot_fees_collected");
host!(ExpiresAfter, Option<Expiry>, "expiresAfter");

pub mod named {
    #[inline(never)]
    pub fn write<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec_named(v)
    }
}
pub mod tuple {
    #[inline(never)]
    pub fn write<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(v)
    }
}
