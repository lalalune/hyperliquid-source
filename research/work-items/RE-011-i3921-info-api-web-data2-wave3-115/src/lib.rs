#![forbid(unsafe_code)]

pub mod m2 {
    use serde::{
        ser::{SerializeMap, SerializeStruct},
        Serialize,
    };

    #[derive(Clone, Copy)]
    pub struct Val8(pub f64);
    impl Serialize for Val8 {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_f64(self.0)
        }
    }

    #[derive(Clone, Copy)]
    pub struct FloatVal(pub f64);
    impl FloatVal {
        pub fn convert(self) -> u64 {
            let u = self.0.to_bits();
            if (u & (1u64 << 63)) != 0 {
                !u
            } else {
                u | (1u64 << 63)
            }
        }
        pub fn is_zero(&self) -> bool {
            self.convert() == FloatVal(0.0).convert()
        }
    }
    impl Serialize for FloatVal {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_f64(self.0)
        }
    }

    #[derive(Clone, Copy)]
    pub struct Addr20(pub [u8; 20]);
    impl Serialize for Addr20 {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u8(self.0[0])
        }
    }

    macro_rules! opaque_ser {
        ($ty:ty) => {
            impl Serialize for $ty {
                #[inline(never)]
                fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                    s.serialize_u64(0)
                }
            }
        };
    }

    #[derive(Clone)]
    pub struct SpotState168 {
        pub pmr: Option<Val8>,
        pub balances: Vec<u64>,
        pub evm_escrows: Vec<u64>,
        pub rest: [u64; 13],
    }
    opaque_ser!(SpotState168);

    #[derive(Clone)]
    pub struct ChState112(pub Vec<u64>, pub [u64; 11]);
    opaque_ser!(ChState112);

    #[derive(Clone)]
    pub struct Meta64(pub Vec<u64>, pub [u64; 5]);
    opaque_ser!(Meta64);

    #[derive(Clone)]
    pub struct Twap32(pub Option<(Vec<u64>, u64)>);
    opaque_ser!(Twap32);

    #[derive(Clone)]
    pub struct SideSpecs48(pub [String; 2]);
    opaque_ser!(SideSpecs48);

    #[derive(Clone)]
    pub struct QuoteToken24(pub String);
    opaque_ser!(QuoteToken24);

    #[derive(Clone, Copy)]
    pub struct TagA(pub u64);
    opaque_ser!(TagA);
    #[derive(Clone, Copy)]
    pub struct TagB(pub u64);
    opaque_ser!(TagB);
    #[derive(Clone, Copy)]
    pub struct TagC(pub u64);
    opaque_ser!(TagC);
    #[derive(Clone, Copy)]
    pub struct TagD(pub u64);
    opaque_ser!(TagD);
    #[derive(Clone, Copy)]
    pub struct TagE(pub u64);
    opaque_ser!(TagE);
    #[derive(Clone, Copy)]
    pub struct TagF(pub u64);
    opaque_ser!(TagF);

    macro_rules! keep_entry {
        ($name:ident, $ty:ty) => {
            #[inline(never)]
            pub fn $name(
                ser: &mut serde_json::Serializer<&mut Vec<u8>>,
                k: &str,
                v: &$ty,
            ) -> Result<(), serde_json::Error> {
                let mut m = serde::Serializer::serialize_map(ser, None)?;
                m.serialize_entry(k, v)?;
                SerializeMap::end(m)
            }
        };
    }

    macro_rules! keep_sf {
        ($name:ident, $ty:ty, $key:literal) => {
            #[inline(never)]
            pub fn $name(
                ser: &mut serde_json::Serializer<&mut Vec<u8>>,
                v1: &$ty,
                v2: &$ty,
                v3: &$ty,
                v4: &$ty,
            ) -> Result<(), serde_json::Error> {
                let mut s = serde::Serializer::serialize_struct(ser, "S", 4)?;
                s.serialize_field($key, v1)?;
                s.serialize_field($key, v2)?;
                s.serialize_field($key, v3)?;
                s.serialize_field($key, v4)?;
                SerializeStruct::end(s)
            }
        };
    }

    keep_entry!(ke_val8, Val8);
    keep_entry!(ke_float, FloatVal);
    keep_entry!(ke_u64, u64);
    keep_entry!(ke_opt_u64, Option<u64>);
    keep_entry!(ke_bool, bool);
    keep_entry!(ke_addr20, Addr20);
    keep_entry!(ke_opt_addr20, Option<Addr20>);
    keep_entry!(ke_str, String);
    keep_entry!(ke_opt_str, Option<String>);
    keep_entry!(ke_sidespecs, SideSpecs48);
    keep_entry!(ke_qtok, QuoteToken24);
    keep_entry!(ke_chs, ChState112);
    keep_entry!(ke_spot, SpotState168);
    keep_entry!(ke_meta, Meta64);
    keep_entry!(ke_twap, Twap32);
    keep_entry!(ke_vec_a, Vec<TagA>);
    keep_entry!(ke_vec_b, Vec<TagB>);
    keep_entry!(ke_vec_c, Vec<TagC>);
    keep_entry!(ke_vec_d, Vec<TagD>);
    keep_entry!(ke_set_e, std::collections::BTreeSet<u64>);
    keep_entry!(ke_vec_f, Vec<TagF>);

    keep_sf!(ksf_agent_addr, Option<Addr20>, "agentAddress");
    keep_sf!(ksf_agent_vu, Option<u64>, "agentValidUntil");
    keep_sf!(ksf_meta, Meta64, "meta");
    keep_sf!(ksf_asset_ctxs, Vec<TagC>, "assetCtxs");
    keep_sf!(ksf_twap, Twap32, "twapStates");
    keep_sf!(ksf_spot, SpotState168, "spotState");
    keep_sf!(ksf_spot_ctxs, Vec<TagD>, "spotAssetCtxs");
    keep_sf!(ksf_perps_cap, std::collections::BTreeSet<u64>, "perpsAtOpenInterestCap");
}

pub mod m1 {
    use super::m2::*;
    use serde::{ser::SerializeStruct, Serialize};

    pub struct WebData2 {
        pub clearinghouse_state: ChState112,
        pub leading_vaults: Vec<TagA>,
        pub total_vault_equity: Val8,
        pub open_orders: Vec<TagB>,
        pub agent_address: Option<Addr20>,
        pub agent_valid_until: Option<u64>,
        pub cum_ledger: Val8,
        pub meta: Meta64,
        pub asset_ctxs: Vec<TagC>,
        pub server_time: u64,
        pub is_vault: bool,
        pub user: Addr20,
        pub twap_states: Twap32,
        pub spot_state: SpotState168,
        pub spot_asset_ctxs: Vec<TagD>,
        pub opt_out_of_spot_dusting: bool,
        pub perps_at_open_interest_cap: std::collections::BTreeSet<u64>,
    }
    impl Serialize for WebData2 {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let spot_bal_nonempty = !self.spot_state.balances.is_empty();
            let spot_esc_ptr = &self.spot_state.evm_escrows;
            let has_spot_ctxs = !self.spot_asset_ctxs.is_empty();
            let opt_out = &self.opt_out_of_spot_dusting;
            let has_cap = !self.perps_at_open_interest_cap.is_empty();
            let mut s = serializer.serialize_struct("WebData2", 17)?;
            s.serialize_field("clearinghouseState", &self.clearinghouse_state)?;
            s.serialize_field("leadingVaults", &self.leading_vaults)?;
            s.serialize_field("totalVaultEquity", &self.total_vault_equity)?;
            s.serialize_field("openOrders", &self.open_orders)?;
            s.serialize_field("agentAddress", &self.agent_address)?;
            s.serialize_field("agentValidUntil", &self.agent_valid_until)?;
            s.serialize_field("cumLedger", &self.cum_ledger)?;
            s.serialize_field("meta", &self.meta)?;
            s.serialize_field("assetCtxs", &self.asset_ctxs)?;
            s.serialize_field("serverTime", &self.server_time)?;
            s.serialize_field("isVault", &self.is_vault)?;
            s.serialize_field("user", &self.user)?;
            s.serialize_field("twapStates", &self.twap_states)?;
            if spot_bal_nonempty || !spot_esc_ptr.is_empty() {
                s.serialize_field("spotState", &self.spot_state)?;
            }
            if has_spot_ctxs {
                s.serialize_field("spotAssetCtxs", &self.spot_asset_ctxs)?;
            }
            if *opt_out {
                s.serialize_field("optOutOfSpotDusting", opt_out)?;
            }
            if has_cap {
                s.serialize_field("perpsAtOpenInterestCap", &self.perps_at_open_interest_cap)?;
            }
            s.end()
        }
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct OutcomeMeta {
        pub outcomes: Vec<TagA>,
        pub questions: Vec<TagB>,
        pub deployers: Vec<TagF>,
        #[serde(skip_serializing_if = "FloatVal::is_zero")]
        pub fee_scale: FloatVal,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct OutcomeInfo {
        pub outcome: u64,
        pub name: String,
        pub description: String,
        pub side_specs: SideSpecs48,
        pub quote_token: QuoteToken24,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub venue: Option<String>,
        #[serde(skip_serializing_if = "FloatVal::is_zero")]
        pub deployer_fee_scale: FloatVal,
    }

    // Multi-key caller inside m1 so LLVM does not IPSCCP-outline single-key serialize_field
    // for types that appear under multiple keys in Node #115.
    #[derive(Serialize)]
    pub struct MultiKeyHelper {
        pub a1: u64,
        pub a2: u64,
        pub b1: Addr20,
        pub b2: Addr20,
        pub c1: ChState112,
        pub c2: ChState112,
        pub d1: Vec<TagA>,
        pub d2: Vec<TagA>,
        pub e1: Vec<TagB>,
        pub e2: Vec<TagB>,
        pub f1: Vec<TagF>,
        pub f2: Vec<TagF>,
        pub g1: FloatVal,
        pub g2: FloatVal,
        pub h1: SideSpecs48,
        pub h2: SideSpecs48,
        pub i1: QuoteToken24,
        pub i2: QuoteToken24,
        pub j1: Option<String>,
        pub j2: Option<String>,
    }
}

#[inline(never)]
pub fn keep_ser_fns() -> [usize; 4] {
    [
        <m1::WebData2 as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::OutcomeMeta as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::OutcomeInfo as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::MultiKeyHelper as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
    ]
}

#[cfg(test)]
mod tests {
    use super::m1::WebData2;
    use super::m2::*;
    use std::collections::BTreeSet;

    fn base_web_data2() -> WebData2 {
        WebData2 {
            clearinghouse_state: ChState112(Vec::new(), [0; 11]),
            leading_vaults: Vec::new(),
            total_vault_equity: Val8(12.5),
            open_orders: Vec::new(),
            agent_address: None,
            agent_valid_until: None,
            cum_ledger: Val8(3.25),
            meta: Meta64(Vec::new(), [0; 5]),
            asset_ctxs: Vec::new(),
            server_time: 1_700_000_000_000,
            is_vault: false,
            user: Addr20([0x11; 20]),
            twap_states: Twap32(None),
            spot_state: SpotState168 {
                pmr: None,
                balances: Vec::new(),
                evm_escrows: Vec::new(),
                rest: [0; 13],
            },
            spot_asset_ctxs: Vec::new(),
            opt_out_of_spot_dusting: false,
            perps_at_open_interest_cap: BTreeSet::new(),
        }
    }

    #[test]
    fn omits_all_four_optional_sections_when_empty_or_false() {
        let wd = base_web_data2();
        let val: serde_json::Value = serde_json::to_value(&wd).expect("serialize");
        let obj = val.as_object().expect("json object");
        for k in [
            "clearinghouseState",
            "leadingVaults",
            "totalVaultEquity",
            "openOrders",
            "agentAddress",
            "agentValidUntil",
            "cumLedger",
            "meta",
            "assetCtxs",
            "serverTime",
            "isVault",
            "user",
            "twapStates",
        ] {
            assert!(obj.contains_key(k), "missing required key {k}");
        }
        for k in [
            "spotState",
            "spotAssetCtxs",
            "optOutOfSpotDusting",
            "perpsAtOpenInterestCap",
        ] {
            assert!(!obj.contains_key(k), "optional key {k} should be omitted");
        }
    }

    #[test]
    fn includes_spot_state_when_balances_nonempty() {
        let mut wd = base_web_data2();
        wd.spot_state.balances.push(1);
        let val: serde_json::Value = serde_json::to_value(&wd).expect("serialize");
        assert!(val.as_object().expect("obj").contains_key("spotState"));
    }

    #[test]
    fn includes_spot_state_when_only_evm_escrows_nonempty() {
        let mut wd = base_web_data2();
        wd.spot_state.evm_escrows.push(99);
        let val: serde_json::Value = serde_json::to_value(&wd).expect("serialize");
        assert!(val.as_object().expect("obj").contains_key("spotState"));
    }

    #[test]
    fn includes_remaining_optional_fields_when_populated() {
        let mut wd = base_web_data2();
        wd.spot_asset_ctxs.push(TagD(1));
        wd.opt_out_of_spot_dusting = true;
        wd.perps_at_open_interest_cap.insert(7);
        let val: serde_json::Value = serde_json::to_value(&wd).expect("serialize");
        let obj = val.as_object().expect("obj");
        assert!(obj.contains_key("spotAssetCtxs"));
        assert_eq!(obj.get("optOutOfSpotDusting"), Some(&serde_json::Value::Bool(true)));
        assert!(obj.contains_key("perpsAtOpenInterestCap"));
    }

    #[test]
    fn emits_keys_in_node115_wire_order() {
        let mut wd = base_web_data2();
        wd.spot_state.balances.push(1);
        wd.spot_asset_ctxs.push(TagD(1));
        wd.opt_out_of_spot_dusting = true;
        wd.perps_at_open_interest_cap.insert(1);
        let raw = serde_json::to_string(&wd).expect("serialize");
        let keys = [
            "\"clearinghouseState\":",
            "\"leadingVaults\":",
            "\"totalVaultEquity\":",
            "\"openOrders\":",
            "\"agentAddress\":",
            "\"agentValidUntil\":",
            "\"cumLedger\":",
            "\"meta\":",
            "\"assetCtxs\":",
            "\"serverTime\":",
            "\"isVault\":",
            "\"user\":",
            "\"twapStates\":",
            "\"spotState\":",
            "\"spotAssetCtxs\":",
            "\"optOutOfSpotDusting\":",
            "\"perpsAtOpenInterestCap\":",
        ];
        let mut prev = 0usize;
        for k in keys {
            let pos = raw.find(k).expect("key present");
            assert!(pos >= prev, "key {k} out of order in {raw}");
            prev = pos + k.len();
        }
    }
}
