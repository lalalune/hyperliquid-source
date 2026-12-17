#![forbid(unsafe_code)]
//! Independently authored: MessagePack (rmp-serde) serialization of a risk question-book
//! outcome spec and of the 3-key entry that wraps it, in two type variants.
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Variant whose deployer is the named newtype OutcomeDeployer (the name is in node #115 .rodata).
pub mod book {
    use serde::Serialize;

    /// Build device: node #115 wraps an H160 (its serialize_newtype_struct callee 0x52f1510 calls
    /// impl-serde to_hex_raw), but with an H160 inside, this single-crate build inlines that call
    /// (negative a). [u8; 20] keeps it out of line, as in node #115.
    #[derive(Serialize, Default)]
    pub struct OutcomeDeployer(pub [u8; 20]);

    #[derive(Serialize, Default)]
    pub struct TaggedName {
        #[serde(rename = "t")]
        pub tag: std::cell::Cell<u64>,
        #[serde(rename = "n")]
        pub name: String,
    }

    #[derive(Serialize, Default)]
    pub struct SideMap(pub [TaggedName; 2]);

    /// Same 5-key layout as the OutcomeSpec of RE-007-node115-risk-question-json (0x3c050b0).
    #[derive(Serialize, Default)]
    pub struct OutcomeSpec {
        #[serde(rename = "s")]
        pub sides: SideMap,
        #[serde(rename = "n")]
        pub name: String,
        #[serde(rename = "d")]
        pub description: String,
        #[serde(rename = "D")]
        pub deployer: Option<OutcomeDeployer>,
        #[serde(rename = "f")]
        pub fee: f64,
    }

    /// 3-key struct (o = OutcomeSpec +0x0, d = String +0x90, f = f64 +0xa8).
    #[derive(Serialize, Default)]
    pub struct OutcomeEntry {
        #[serde(rename = "o")]
        pub spec: OutcomeSpec,
        #[serde(rename = "f")]
        pub fee: f64,
        #[serde(rename = "d")]
        pub description: String,
    }
}

/// Variant whose deployer is a bare H160 (impl-serde hex string, no newtype name).
pub mod plain {
    use serde::Serialize;

    #[derive(Serialize, Default)]
    pub struct TaggedName {
        #[serde(rename = "t")]
        pub tag: std::cell::Cell<u64>,
        #[serde(rename = "n")]
        pub name: String,
    }

    #[derive(Serialize, Default)]
    pub struct SideMap(pub [TaggedName; 2]);

    /// Same 5-key layout as the OutcomeSpec of RE-007-node115-risk-question-json (0x3c050b0).
    #[derive(Serialize, Default)]
    pub struct OutcomeSpec {
        #[serde(rename = "s")]
        pub sides: SideMap,
        #[serde(rename = "n")]
        pub name: String,
        #[serde(rename = "d")]
        pub description: String,
        #[serde(rename = "D")]
        pub deployer: Option<primitive_types::H160>,
        #[serde(rename = "f")]
        pub fee: f64,
    }

    /// 3-key struct (o = OutcomeSpec +0x0, d = String +0x90, f = f64 +0xa8).
    #[derive(Serialize, Default)]
    pub struct OutcomeEntry {
        #[serde(rename = "o")]
        pub spec: OutcomeSpec,
        #[serde(rename = "f")]
        pub fee: f64,
        #[serde(rename = "d")]
        pub description: String,
    }
}

macro_rules! instances {
    ($m:ident) => {{
        let mut m = std::collections::BTreeMap::new();
        m.insert(1u64, $m::OutcomeEntry::default());
        let _ = black_box(rmp_serde::to_vec(black_box(&m)));
        let _ = black_box(rmp_serde::to_vec(black_box(&$m::OutcomeEntry::default())));
        let mut s = std::collections::BTreeMap::new();
        s.insert(1u64, $m::OutcomeSpec::default());
        let _ = black_box(rmp_serde::to_vec(black_box(&s)));
        let _ = black_box(rmp_serde::to_vec(black_box(&$m::OutcomeSpec::default())));
    }};
}

fn main() {
    instances!(book);
    instances!(plain);
}
