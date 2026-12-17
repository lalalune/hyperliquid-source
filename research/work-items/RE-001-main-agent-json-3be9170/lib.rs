#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
use std::hint::black_box;

/// 20-byte address with the impl-serde impl_fixed_hash_serde Serialize shape.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct H160(pub [u8; 20]);

impl Serialize for H160 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 2 + 2 * 20];
        hl_l1s_maser_util::serialize_raw(&mut slice, &self.0, serializer)
    }
}

pub mod agent_tracker {
    use super::*;
    pub use hl_l1s_maser_util::Time;
    pub struct MainAgent {
        pub valid_until: Option<Time>,
        pub address: H160,
    }

    pub struct ExtraAgent {
        pub name: String,
        pub valid_until: Option<Time>,
        pub address: H160,
    }
    #[inline(never)]
    fn fields(time: &Option<Time>) -> usize {
        1 + usize::from(time.is_some())
    }
    impl Serialize for MainAgent {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let count = fields(&self.valid_until);
            let mut map = serializer.serialize_struct("MainAgent", count)?;
            if self.valid_until.is_some() {
                map.serialize_field("v", &self.valid_until)?;
            }
            map.serialize_field("a", &self.address)?;
            map.end()
        }
    }
    #[inline(never)]
    fn count(time: &Option<Time>, n: usize) -> usize {
        1 + usize::from(time.is_some()) + usize::from(n != 0)
    }
    impl Serialize for ExtraAgent {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let n = self.name.len();
            let count = count(&self.valid_until, n);
            let mut map = serializer.serialize_struct("ExtraAgent", count)?;
            if !self.name.is_empty() {
                map.serialize_field("n", &self.name)?;
            }
            if self.valid_until.is_some() {
                map.serialize_field("v", &self.valid_until)?;
            }
            map.serialize_field("a", &self.address)?;
            map.end()
        }
    }
}
pub use agent_tracker::*;

pub fn anchor_all() {
    let a: MainAgent = MainAgent {
        valid_until: black_box(None),
        address: black_box(H160::default()),
    };
    let x: ExtraAgent = ExtraAgent {
        name: black_box(String::new()),
        valid_until: black_box(None),
        address: black_box(H160::default()),
    };
    let mut j = Vec::new();
    black_box(serde_json::to_writer_pretty(&mut j, &a).ok());
    black_box(serde_json::to_writer_pretty(&mut j, &x).ok());
    black_box(j);
}
