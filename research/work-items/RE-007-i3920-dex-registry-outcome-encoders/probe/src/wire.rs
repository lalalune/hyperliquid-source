pub mod util {
    #[inline]
    pub fn is_default<T: Default + PartialEq>(x: &T) -> bool { *x == T::default() }
}
pub mod names {
    use serde::Serialize;
    #[derive(Serialize, Default)]
    pub struct Pair(pub String, pub String);
}
pub mod ids {
    use serde::Serialize;
    #[derive(Serialize, Default, Clone, Copy)]
    pub struct Token(pub u64);
    #[derive(Serialize, Clone, Copy)]
    pub struct Ratio(pub std::num::NonZeroU64);
    impl Default for Ratio { fn default() -> Ratio { Ratio(std::num::NonZeroU64::MIN) } }
    #[derive(Serialize, Clone, Copy)]
    pub struct Millis(pub std::num::NonZeroU64);
    impl Default for Millis { fn default() -> Millis { Millis(std::num::NonZeroU64::MIN) } }
    #[derive(Serialize, Default, Clone)]
    pub struct Name(pub String);
}
pub mod px {
    use serde::{Serialize, Serializer};
    pub struct F(pub float_ord::FloatOrd<f64>);
    impl Default for F { fn default() -> F { F(float_ord::FloatOrd(0.0)) } }
    impl PartialEq for F { #[inline]
 fn eq(&self, o: &F) -> bool { self.0 == o.0 } }
    impl Serialize for F {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0 .0) }
    }
}
pub mod outcome_deploy {
    use super::ids::*;
    use super::names::Pair;
    use serde::Serialize;
    #[derive(Serialize, Default)]
    pub struct UnvalidatedCollection<T>(pub T);
    #[derive(Serialize, Default)]
    pub struct SideMap<T>(pub (T, T));
    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct OutcomeArgs {
        pub quote_token: Token,
        pub name_and_description: Pair,
        pub side_names: SideMap<Name>,
    }
    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct RegisterQuestion {
        pub quote_token: Token,
        pub question_name_and_description: Pair,
        pub fallback_name_and_description: Pair,
        pub named_outcomes: UnvalidatedCollection<Vec<(Pair, SideMap<Name>)>>,
    }
    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct TemplateInstance {
        pub id: Name,
        pub keyword_to_value: UnvalidatedCollection<Vec<(String, String)>>,
    }
}
pub mod outcome_meta {
    use super::{px::F, util::is_default};
    use serde::Serialize;
    #[derive(Serialize, Default)]
    pub struct SideSpec { pub name: String, pub token: Option<String> }
    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct OutcomeSpec {
        pub outcome: u64,
        pub name: String,
        pub description: String,
        pub side_specs: [SideSpec; 1],
        pub quote_token: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub venue: Option<String>,
        #[serde(skip_serializing_if = "is_default")]
        pub deployer_fee_scale: F,
    }
    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct Question { pub question: u64, pub name: String, pub description: String, pub fallback_outcome: u64, pub named_outcomes: Vec<u64>, pub settled_named_outcomes: Vec<u64> }
    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct Deployer { pub deployer: String, pub venue: String, pub sub_deployers: Vec<String> }
    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct OutcomeMeta {
        pub outcomes: Vec<OutcomeSpec>,
        pub questions: Vec<Question>,
        pub deployers: Vec<Deployer>,
        #[serde(skip_serializing_if = "is_default")]
        pub fee_scale: F,
    }
}
pub mod guard {
    use super::ids::Millis;
    use serde::Serialize;
    #[derive(Serialize, Default, Clone, Copy)]
    pub struct BucketGuard { pub last_bucket: u64, pub bucket_millis: Millis }
}
pub mod gas {
    use super::{guard::BucketGuard, ids::*};
    use serde::Serialize;
    #[derive(Serialize, Default)]
    pub struct GasAuction {
        pub bucket_guard: BucketGuard,
        pub start_gas_wei: Token,
        pub end_gas_wei: Option<Token>,
        pub token: Token,
        pub initial_gas_to_last_auction_gas_ratio: Ratio,
        pub min_gas: u64,
    }
    #[derive(Serialize, Default)]
    pub struct GasAuctionSibling {
        pub bucket_guard: BucketGuard,
        pub start_gas_wei: Token,
        pub end_gas_wei: Option<Token>,
        pub token: Token,
        pub initial_gas_to_last_auction_gas_ratio: Ratio,
        pub floor_gas: u64,
    }
}
pub mod reference_oracle {
    use super::{kto::ConfigChangesStandIn};
    use serde::Serialize;
    #[derive(Serialize, Default, Clone, Copy)]
    pub enum ReferenceOracleMode { #[default] #[serde(rename = "e")] E, #[serde(rename = "a")] A, #[serde(rename = "d")] D }
    #[inline]
    fn is_default<T: Default + PartialEq>(x: &T) -> bool { *x == T::default() }
    #[inline]
    fn is_set(x: &bool) -> bool { *x }
    #[derive(Serialize, Default)]
    pub struct ReferenceOracleConfig {
        pub m: ReferenceOracleMode,
        pub n: u64,
        pub r: f64,
        #[serde(skip_serializing_if = "is_default")]
        pub k: bool,
        #[serde(skip_serializing_if = "is_default")]
        pub c: bool,
    }
    #[derive(Serialize, Default)]
    pub struct ReferenceOracleConfigs { pub d: ReferenceOracleConfig, pub kto: ConfigChangesStandIn }
    #[derive(Serialize, Default)]
    pub struct ReferenceOracleConfigsSibling { pub d: ReferenceOracleConfigSibling, pub kto: ConfigChangesStandIn }
    #[derive(Serialize, Default)]
    pub struct ReferenceOracleConfigSibling {
        pub m: ReferenceOracleMode,
        pub n: u64,
        pub r: f64,
        #[serde(skip_serializing_if = "is_default")]
        pub k: bool,
        #[serde(skip_serializing_if = "is_set")]
        pub on: bool,
    }
}
pub mod kto {
    use serde::Serialize;
    #[derive(Serialize, Default)]
    pub struct ConfigChangesStandIn { pub a: String, pub b: u64 }
}
