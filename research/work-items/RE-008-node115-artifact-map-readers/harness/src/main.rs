//! Readers of the node's artifact records from `serde_json::Value`.
#![allow(dead_code, unexpected_cfgs)]
#![recursion_limit = "512"]
use std::hint::black_box as bb;
use serde_json::{from_value, Value};
pub mod artifacts;
use artifacts::*;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
macro_rules! r10 { ($e:expr) => {{ $e;$e;$e;$e;$e;$e;$e;$e;$e;$e; }} }
macro_rules! r100 { ($e:expr) => { { r10!({ r10!($e); }); } } }
#[cfg(f0)]
pub mod fill0 {
    /// Build device: a unit of code that only moves the codegen-unit partition.
    pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x));  }
}
#[cfg(f1)]
pub mod fill1 {
    /// Build device: a unit of code that only moves the codegen-unit partition.
    pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x));  }
}
#[cfg(f2)]
pub mod fill2 {
    /// Build device: a unit of code that only moves the codegen-unit partition.
    pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x));  }
}
#[cfg(f3)]
pub mod fill3 {
    /// Build device: a unit of code that only moves the codegen-unit partition.
    pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x));  }
}
#[cfg(f4)]
pub mod fill4 {
    /// Build device: a unit of code that only moves the codegen-unit partition.
    pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x));  }
}
#[cfg(f5)]
pub mod fill5 {
    /// Build device: a unit of code that only moves the codegen-unit partition.
    pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x));  }
}
#[cfg(f6)]
pub mod fill6 {
    /// Build device: a unit of code that only moves the codegen-unit partition.
    pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x));  }
}
#[cfg(f7)]
pub mod fill7 {
    /// Build device: a unit of code that only moves the codegen-unit partition.
    pub fn fill(x: u64) { r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x)); r100!(std::hint::black_box(x));  }
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
pub enum OneOrMany<T> { Many(Vec<T>), One(T) }
fn main() {
    let v: Value = serde_json::from_str(bb("[1]")).unwrap();
    bb(from_value::<IndexedArtifactSerde>(bb(v.clone())).is_ok());
    #[cfg(d0)] bb(from_value::<HotfixArgs>(bb(v.clone())).is_ok());
    #[cfg(d1)] bb(from_value::<NodeMetadata>(bb(v.clone())).is_ok());
    #[cfg(d2)] bb(from_value::<VisorMetadata>(bb(v.clone())).is_ok());
    #[cfg(d3)] bb(from_value::<HotfixMetadata>(bb(v.clone())).is_ok());
    #[cfg(d4)] bb(from_value::<PublisherBinaryMetadata>(bb(v.clone())).is_ok());
    #[cfg(d5)] bb(from_value::<NodeArtifact>(bb(v.clone())).is_ok());
    #[cfg(d6)] bb(from_value::<IndexedArtifactContentSerde>(bb(v.clone())).is_ok());
    #[cfg(d7)] bb(serde_json::from_str::<IndexedArtifactSerde>(bb("")).is_ok());
    #[cfg(d8)] bb(rmp_serde::from_slice::<IndexedArtifactSerde>(bb(b"")).is_ok());
    #[cfg(d9)] bb(from_value::<Vec<IndexedArtifactSerde>>(bb(v.clone())).is_ok());
    #[cfg(d10)] bb(from_value::<L1Map<Address, NodeMetadata>>(bb(v.clone())).is_ok());
    #[cfg(d11)] if let Value::Object(x) = bb(v.clone()) { for y in x { bb(y); } }
    #[cfg(d12)] bb(from_value::<std::collections::BTreeMap<String, String>>(bb(v.clone())).is_ok());
    #[cfg(d13)] bb(from_value::<Value>(bb(v.clone())).is_ok());
    #[cfg(d14)] bb(<IndexedArtifactSerde as serde::Deserialize>::deserialize(bb(&v)).is_ok());
    #[cfg(d15)] bb(from_value::<OneOrMany<u64>>(bb(v.clone())).is_ok());
    #[cfg(f0)] fill0::fill(bb(1));
    #[cfg(f1)] fill1::fill(bb(1));
    #[cfg(f2)] fill2::fill(bb(1));
    #[cfg(f3)] fill3::fill(bb(1));
    #[cfg(f4)] fill4::fill(bb(1));
    #[cfg(f5)] fill5::fill(bb(1));
    #[cfg(f6)] fill6::fill(bb(1));
    #[cfg(f7)] fill7::fill(bb(1));
    #[cfg(o1)] bb(option_unit::Weight::weight(Some(option_unit::Mark), bb(1)));
    bb(v);
}

/// Build device: weight for the codegen unit of `core::option`. rustc puts a method into the unit of its self type, so these
/// statements, which compile to nothing, keep the `Option` readers in a unit of their own when small units are merged.
#[cfg(o1)]
pub mod option_unit {
    macro_rules! x8 { ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* } }
    pub struct Mark;
    pub trait Weight { fn weight(self, x: u64) -> u64; }
    impl Weight for Option<Mark> {
        #[inline(never)]
        fn weight(self, x: u64) -> u64 { let mut x = x; x8! { x8! { x8! { x8! { x ^= 1; x ^= 1; x ^= 1; } } } } x }
    }
}
