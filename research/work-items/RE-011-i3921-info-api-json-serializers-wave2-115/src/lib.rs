#![forbid(unsafe_code)]

pub mod m2 {
    use core::num::{NonZeroU32, NonZeroU8};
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
    pub struct TokenId8(pub u64);
    impl Serialize for TokenId8 {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(self.0)
        }
    }

    #[derive(Clone)]
    pub struct Coin24(pub String);
    impl Serialize for Coin24 {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&self.0)
        }
    }

    // Coin24NoNiche for SpotBalance where coin sorts AFTER Option<T> (5x Option<Val8/TokenId8> at +0x00..+0x50, coin at +0x50)
    #[derive(Clone, Copy)]
    pub struct Coin24NoNiche(pub [u64; 3]);
    impl Serialize for Coin24NoNiche {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(self.0[0])
        }
    }

    // Enum using Cap niche 0x8000_0000_0000_0000 so Option<Map32Niche> uses 0x8000_0000_0000_0001
    #[derive(Clone)]
    pub enum Map32Niche {
        Small(Vec<u64>, u64),
        Large([u64; 3]),
    }
    impl Serialize for Map32Niche {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(0)
        }
    }

    #[derive(Clone)]
    pub struct Spec160(pub String, pub [u64; 17]);
    impl Serialize for Spec160 {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(self.1[0])
        }
    }

    #[derive(Clone, Copy)]
    #[repr(u64)]
    pub enum Question64 {
        A([u64; 7]),
        B([u64; 7]),
    }
    impl Serialize for Question64 {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u32(0)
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

    #[derive(Clone, Copy)]
    #[repr(u8)]
    pub enum Side1 {
        Ask,
        Bid,
    }
    impl Serialize for Side1 {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u8(0)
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

    #[derive(Clone, Copy)]
    pub struct TagA(pub u64);
    opaque_ser!(TagA);
    #[derive(Clone, Copy)]
    pub struct TagB(pub u64);
    opaque_ser!(TagB);
    #[derive(Clone, Copy)]
    pub struct PosInner(pub [u64; 4]);
    opaque_ser!(PosInner);
    #[derive(Clone, Copy)]
    pub struct NoNiche24(pub [u64; 3]);
    opaque_ser!(NoNiche24);

    #[derive(Clone)]
    pub struct SpotState168(pub Option<Val8>, pub [u64; 19]);
    opaque_ser!(SpotState168);

    #[derive(Clone, Copy)]
    pub struct OptAbstr(pub u8);
    opaque_ser!(OptAbstr);

    #[derive(Clone, Copy)]
    pub struct Oid8(pub u64);
    opaque_ser!(Oid8);

    #[derive(Clone, Copy)]
    pub struct Cloid16(pub [u8; 16]);
    opaque_ser!(Cloid16);

    #[derive(Clone, Copy)]
    pub struct OptDexAbstr(pub Option<bool>);
    opaque_ser!(OptDexAbstr);

    #[derive(Clone, Copy)]
    #[repr(u8)]
    pub enum MarginMode {
        None = 0,
        StrictIsolated = 1,
    }
    impl MarginMode {
        #[inline]
        pub fn is_none(&self) -> bool {
            matches!(self, MarginMode::None)
        }
    }
    opaque_ser!(MarginMode);

    #[derive(Clone, Copy)]
    #[repr(u8)]
    pub enum GrowthMode {
        Enabled = 0,
        Disabled = 1,
        Other = 2,
    }
    impl GrowthMode {
        #[inline]
        pub fn is_default(&self) -> bool {
            matches!(self, GrowthMode::Disabled)
        }
    }
    opaque_ser!(GrowthMode);

    #[derive(Clone, Copy)]
    pub struct MaxLev(pub NonZeroU8);
    opaque_ser!(MaxLev);

    #[derive(Clone, Copy)]
    #[repr(C)]
    pub struct LastFeeTime(pub Option<NonZeroU32>, pub [u32; 2]);
    impl LastFeeTime {
        #[inline]
        pub fn is_none(&self) -> bool {
            self.0.is_none()
        }
    }
    opaque_ser!(LastFeeTime);

    #[derive(Clone, Copy)]
    pub struct OptFeeScale(pub Option<Val8>);
    impl OptFeeScale {
        #[inline]
        pub fn is_none(&self) -> bool {
            self.0.is_none()
        }
    }
    opaque_ser!(OptFeeScale);

    #[derive(Clone, Copy)]
    pub struct TokenId16(pub [u8; 16]);
    opaque_ser!(TokenId16);

    #[derive(Clone, Copy)]
    pub struct EvmContract22(pub [u8; 22]);
    opaque_ser!(EvmContract22);

    #[derive(Clone, Copy)]
    #[repr(C)]
    pub struct DebugDetails36 {
        pub a: [u32; 3],
        pub tag: Option<bool>,
        pub b: [u8; 23],
    }
    impl DebugDetails36 {
        #[inline]
        pub fn is_none(&self) -> bool {
            self.tag.is_none()
        }
    }
    opaque_ser!(DebugDetails36);

    #[inline(never)]
    pub fn keep_poly_vec(v: &mut Vec<u64>, s: &[u64]) {
        v.extend_from_slice(s);
    }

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

    keep_entry!(ke_string, String);
    keep_entry!(ke_opt_string, Option<String>);
    keep_entry!(ke_str, &'static str);
    keep_entry!(ke_val8, Val8);
    keep_entry!(ke_opt_val8, Option<Val8>);
    keep_entry!(ke_opt_tok8, Option<TokenId8>);
    keep_entry!(ke_coin24, Coin24);
    keep_entry!(ke_coin24_nn, Coin24NoNiche);
    keep_entry!(ke_bool, bool);
    keep_entry!(ke_u8, u8);
    keep_entry!(ke_maxlev, MaxLev);
    keep_entry!(ke_u32, u32);
    keep_entry!(ke_u64, u64);
    keep_entry!(ke_opt_u64, Option<u64>);
    keep_entry!(ke_map32, Map32Niche);
    keep_entry!(ke_opt_map32, Option<Map32Niche>);
    keep_entry!(ke_spec160, Spec160);
    keep_entry!(ke_opt_q64, Option<Question64>);
    keep_entry!(ke_addr20, Addr20);
    keep_entry!(ke_opt_addr20, Option<Addr20>);
    keep_entry!(ke_side1, Side1);
    keep_entry!(ke_vec_a, Vec<TagA>);
    keep_entry!(ke_vec_b, Vec<TagB>);
    keep_entry!(ke_pos, PosInner);
    keep_entry!(ke_nn24, NoNiche24);
    keep_entry!(ke_spot168, SpotState168);
    keep_entry!(ke_opt_abstr, OptAbstr);
    keep_entry!(ke_oid8, Oid8);
    keep_entry!(ke_opt_cloid, Option<Cloid16>);
    keep_entry!(ke_opt_dex, OptDexAbstr);
    keep_entry!(ke_mm, MarginMode);
    keep_entry!(ke_gm, GrowthMode);
    keep_entry!(ke_lft, LastFeeTime);
    keep_entry!(ke_ofs, OptFeeScale);
    keep_entry!(ke_tid, TokenId16);
    keep_entry!(ke_evmc, EvmContract22);
    keep_entry!(ke_dd, DebugDetails36);

    keep_sf!(ksf_spot, SpotState168, "spotState");
    keep_sf!(ksf_abstr, OptAbstr, "abstraction");
    keep_sf!(ksf_oid, Oid8, "oid");
    keep_sf!(ksf_cloid, Option<Cloid16>, "cloid");
    keep_sf!(ksf_dex, OptDexAbstr, "dexAbstractionEnabled");
    keep_sf!(ksf_mm, MarginMode, "marginMode");
    keep_sf!(ksf_gm, GrowthMode, "growthMode");
    keep_sf!(ksf_lft, LastFeeTime, "lastFeeScaleChangeTime");
    keep_sf!(ksf_ofs, OptFeeScale, "deployerFeeScale");
    keep_sf!(ksf_tid, TokenId16, "tokenId");
    keep_sf!(ksf_evmc, EvmContract22, "evmContract");
    keep_sf!(ksf_dd, DebugDetails36, "debugDetails");
}

pub mod m1 {
    use super::m2::*;
    use serde::{ser::SerializeStruct, Serialize};

    #[inline]
    fn is_false_local(b: &bool) -> bool {
        !*b
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SpotBalance {
        pub coin: Coin24NoNiche,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub token: Option<TokenId8>,
        pub total: Val8,
        pub hold: Val8,
        pub entry_ntl: Val8,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub spot_hold: Option<Val8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub ltv: Option<Val8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub borrowed: Option<Val8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub supplied: Option<Val8>,
    }

    pub struct SpotClearinghouseState {
        pub portfolio_margin_enabled: bool,
        pub balances: Vec<TagA>,
        pub evm_escrows: Vec<TagB>,
        pub portfolio_margin_ratio: Option<Val8>,
        pub token_to_portfolio_borrow_ratio: Option<Map32Niche>,
        pub token_to_portfolio_supply_ratio: Option<Map32Niche>,
        pub token_to_available_after_maintenance: Option<Map32Niche>,
    }
    impl Serialize for SpotClearinghouseState {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let pme = &self.portfolio_margin_enabled;
            let has_esc = !self.evm_escrows.is_empty();
            let has_pmr = self.portfolio_margin_ratio.is_some();
            let has_br = self.token_to_portfolio_borrow_ratio.is_some();
            let has_sr = self.token_to_portfolio_supply_ratio.is_some();
            let has_am = self.token_to_available_after_maintenance.is_some();
            let mut s = serializer.serialize_struct("SpotClearinghouseState", 7)?;
            if *pme {
                s.serialize_field("portfolioMarginEnabled", pme)?;
            }
            s.serialize_field("balances", &self.balances)?;
            if has_esc {
                s.serialize_field("evmEscrows", &self.evm_escrows)?;
            }
            if has_pmr {
                s.serialize_field("portfolioMarginRatio", &self.portfolio_margin_ratio)?;
            }
            if has_br {
                s.serialize_field("tokenToPortfolioBorrowRatio", &self.token_to_portfolio_borrow_ratio)?;
            }
            if has_sr {
                s.serialize_field("tokenToPortfolioSupplyRatio", &self.token_to_portfolio_supply_ratio)?;
            }
            if has_am {
                s.serialize_field("tokenToAvailableAfterMaintenance", &self.token_to_available_after_maintenance)?;
            }
            s.end()
        }
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct OutcomeSpecEntry {
        pub spec: Spec160,
        pub settle_fraction: Val8,
        pub details: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub question: Option<Question64>,
    }

    #[derive(Serialize)]
    #[serde(tag = "type", content = "position", rename_all = "camelCase")]
    pub enum AssetPosition {
        OneWay(PosInner),
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct PerpAssetInfo {
        pub sz_decimals: u8,
        pub name: Coin24,
        pub max_leverage: MaxLev,
        pub margin_table_id: u32,
        #[serde(skip_serializing_if = "is_false_local")]
        pub only_isolated: bool,
        #[serde(skip_serializing_if = "is_false_local")]
        pub is_delisted: bool,
        #[serde(skip_serializing_if = "MarginMode::is_none")]
        pub margin_mode: MarginMode,
        #[serde(skip_serializing_if = "GrowthMode::is_default")]
        pub growth_mode: GrowthMode,
        #[serde(skip_serializing_if = "LastFeeTime::is_none")]
        pub last_fee_scale_change_time: LastFeeTime,
        #[serde(skip_serializing_if = "OptFeeScale::is_none")]
        pub deployer_fee_scale: OptFeeScale,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SpotToken {
        pub name: Coin24,
        pub sz_decimals: u8,
        pub wei_decimals: u8,
        pub index: u64,
        pub token_id: TokenId16,
        pub is_canonical: bool,
        pub evm_contract: EvmContract22,
        pub full_name: Option<String>,
        pub deployer_trading_fee_share: Val8,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub deployer_label: Option<String>,
        #[serde(skip_serializing_if = "DebugDetails36::is_none")]
        pub debug_details: DebugDetails36,
    }

    pub struct SubAccount {
        pub name: String,
        pub sub_account_user: Addr20,
        pub master: Addr20,
        pub dex_to_clearinghouse_state: Map32Niche,
        pub spot_state: SpotState168,
        pub abstraction: OptAbstr,
    }
    impl Serialize for SubAccount {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let abstraction = &self.abstraction;
            let mut s = serializer.serialize_struct("SubAccount", 6)?;
            s.serialize_field("name", &self.name)?;
            s.serialize_field("subAccountUser", &self.sub_account_user)?;
            s.serialize_field("master", &self.master)?;
            s.serialize_field("dexToClearinghouseState", &self.dex_to_clearinghouse_state)?;
            s.serialize_field("spotState", &self.spot_state)?;
            if abstraction.0 != 0 {
                s.serialize_field("abstraction", abstraction)?;
            }
            s.end()
        }
    }

    pub struct FrontendOpenOrder {
        pub coin: Coin24,
        pub side: Side1,
        pub limit_px: Val8,
        pub sz: Val8,
        pub oid: Oid8,
        pub timestamp: u64,
        pub orig_sz: Val8,
        pub reduce_only: bool,
        pub cloid: Option<Cloid16>,
    }
    impl Serialize for FrontendOpenOrder {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let Self {
                ref coin,
                ref side,
                ref limit_px,
                ref sz,
                ref oid,
                ref timestamp,
                ref orig_sz,
                ref reduce_only,
                ref cloid,
            } = *self;
            let has_cloid = cloid.is_some();
            let mut s = serializer.serialize_struct("FrontendOpenOrder", 9)?;
            s.serialize_field("coin", coin)?;
            s.serialize_field("side", side)?;
            s.serialize_field("limitPx", limit_px)?;
            s.serialize_field("sz", sz)?;
            s.serialize_field("oid", oid)?;
            s.serialize_field("timestamp", timestamp)?;
            s.serialize_field("origSz", orig_sz)?;
            if *reduce_only {
                s.serialize_field("reduceOnly", reduce_only)?;
            }
            if has_cloid {
                s.serialize_field("cloid", cloid)?;
            }
            s.end()
        }
    }

    pub struct WebData3UserState {
        pub agent_address: Option<Addr20>,
        pub agent_valid_until: Option<u64>,
        pub cum_ledger: Val8,
        pub server_time: u64,
        pub is_vault: bool,
        pub user: Addr20,
        pub opt_out_of_spot_dusting: bool,
        pub dex_abstraction_enabled: OptDexAbstr,
        pub abstraction: OptAbstr,
    }
    impl Serialize for WebData3UserState {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let opt_out = &self.opt_out_of_spot_dusting;
            let has_dex = self.dex_abstraction_enabled.0.is_some();
            let abstraction = &self.abstraction;
            let mut s = serializer.serialize_struct("WebData3UserState", 9)?;
            s.serialize_field("agentAddress", &self.agent_address)?;
            s.serialize_field("agentValidUntil", &self.agent_valid_until)?;
            s.serialize_field("cumLedger", &self.cum_ledger)?;
            s.serialize_field("serverTime", &self.server_time)?;
            s.serialize_field("isVault", &self.is_vault)?;
            s.serialize_field("user", &self.user)?;
            if *opt_out {
                s.serialize_field("optOutOfSpotDusting", opt_out)?;
            }
            if has_dex {
                s.serialize_field("dexAbstractionEnabled", &self.dex_abstraction_enabled)?;
            }
            if abstraction.0 != 0 {
                s.serialize_field("abstraction", abstraction)?;
            }
            s.end()
        }
    }

    #[derive(Serialize)]
    #[serde(tag = "type", content = "data", rename_all = "camelCase")]
    pub enum PortfolioLinkStatus {
        Unlinked,
        Requested,
        Linked { child_addresses: NoNiche24 },
    }

    #[derive(Serialize)]
    #[serde(tag = "role", content = "data", rename_all = "camelCase")]
    pub enum UserRole {
        Missing,
        User,
        Agent { user: Addr20 },
        Vault,
        SubAccount { master: Addr20 },
    }
}

#[inline(never)]
pub fn keep_ser_fns() -> [usize; 11] {
    [
        <m1::SpotBalance as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::SpotClearinghouseState as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::OutcomeSpecEntry as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::AssetPosition as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::PerpAssetInfo as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::SpotToken as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::SubAccount as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::FrontendOpenOrder as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::WebData3UserState as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::PortfolioLinkStatus as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::UserRole as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
    ]
}

#[cfg(test)]
mod tests {
    use super::m1::*;
    use super::m2::*;
    use core::num::NonZeroU8;

    #[test]
    fn spot_balance_and_clearinghouse_skip_optional_fields() {
        let sb = SpotBalance {
            coin: Coin24NoNiche([1, 2, 3]),
            token: None,
            total: Val8(10.0),
            hold: Val8(1.0),
            entry_ntl: Val8(5.0),
            spot_hold: None,
            ltv: None,
            borrowed: None,
            supplied: None,
        };
        let s = serde_json::to_string(&sb).expect("serialize SpotBalance");
        assert!(s.contains("\"coin\""), "missing coin: {s}");
        assert!(s.contains("\"entryNtl\""), "missing entryNtl: {s}");
        assert!(!s.contains("\"token\""), "unexpected token: {s}");
        assert!(!s.contains("\"borrowed\""), "unexpected borrowed: {s}");

        let scs = SpotClearinghouseState {
            portfolio_margin_enabled: false,
            balances: Vec::new(),
            evm_escrows: Vec::new(),
            portfolio_margin_ratio: None,
            token_to_portfolio_borrow_ratio: None,
            token_to_portfolio_supply_ratio: None,
            token_to_available_after_maintenance: None,
        };
        let s2 = serde_json::to_string(&scs).expect("serialize SpotClearinghouseState");
        assert_eq!(s2, "{\"balances\":[]}");
    }

    #[test]
    fn perp_asset_info_and_spot_token_field_names_and_skips() {
        let pai = PerpAssetInfo {
            sz_decimals: 4,
            name: Coin24("BTC".to_string()),
            max_leverage: MaxLev(NonZeroU8::new(50).expect("nonzero")),
            margin_table_id: 1,
            only_isolated: false,
            is_delisted: false,
            margin_mode: MarginMode::None,
            growth_mode: GrowthMode::Disabled,
            last_fee_scale_change_time: LastFeeTime(None, [0; 2]),
            deployer_fee_scale: OptFeeScale(None),
        };
        let s = serde_json::to_string(&pai).expect("serialize PerpAssetInfo");
        assert!(s.contains("\"szDecimals\":4"), "{s}");
        assert!(s.contains("\"marginTableId\":1"), "{s}");
        assert!(!s.contains("onlyIsolated"), "{s}");
        assert!(!s.contains("growthMode"), "{s}");

        let st = SpotToken {
            name: Coin24("PURR".to_string()),
            sz_decimals: 0,
            wei_decimals: 5,
            index: 1,
            token_id: TokenId16([0; 16]),
            is_canonical: true,
            evm_contract: EvmContract22([0; 22]),
            full_name: None,
            deployer_trading_fee_share: Val8(0.0),
            deployer_label: None,
            debug_details: DebugDetails36 {
                a: [0; 3],
                tag: None,
                b: [0; 23],
            },
        };
        let s2 = serde_json::to_string(&st).expect("serialize SpotToken");
        assert!(s2.contains("\"weiDecimals\":5"), "{s2}");
        assert!(s2.contains("\"isCanonical\":true"), "{s2}");
        assert!(!s2.contains("deployerLabel"), "{s2}");
        assert!(!s2.contains("debugDetails"), "{s2}");
    }

    #[test]
    fn sub_account_open_order_and_webdata3_skip_defaults() {
        let sa = SubAccount {
            name: "s1".to_string(),
            sub_account_user: Addr20([0; 20]),
            master: Addr20([1; 20]),
            dex_to_clearinghouse_state: Map32Niche::Small(Vec::new(), 0),
            spot_state: SpotState168(None, [0; 19]),
            abstraction: OptAbstr(0),
        };
        let s1 = serde_json::to_string(&sa).expect("serialize SubAccount");
        assert!(s1.contains("\"subAccountUser\""), "{s1}");
        assert!(!s1.contains("\"abstraction\""), "{s1}");

        let fo = FrontendOpenOrder {
            coin: Coin24("ETH".to_string()),
            side: Side1::Bid,
            limit_px: Val8(2000.0),
            sz: Val8(1.0),
            oid: Oid8(7),
            timestamp: 123,
            orig_sz: Val8(1.0),
            reduce_only: false,
            cloid: None,
        };
        let s2 = serde_json::to_string(&fo).expect("serialize FrontendOpenOrder");
        assert!(s2.contains("\"limitPx\""), "{s2}");
        assert!(!s2.contains("reduceOnly"), "{s2}");
        assert!(!s2.contains("cloid"), "{s2}");

        let wd = WebData3UserState {
            agent_address: None,
            agent_valid_until: None,
            cum_ledger: Val8(0.0),
            server_time: 99,
            is_vault: false,
            user: Addr20([2; 20]),
            opt_out_of_spot_dusting: false,
            dex_abstraction_enabled: OptDexAbstr(None),
            abstraction: OptAbstr(0),
        };
        let s3 = serde_json::to_string(&wd).expect("serialize WebData3UserState");
        assert!(s3.contains("\"serverTime\":99"), "{s3}");
        assert!(!s3.contains("optOutOfSpotDusting"), "{s3}");
        assert!(!s3.contains("dexAbstractionEnabled"), "{s3}");
    }

    #[test]
    fn tagged_enums_asset_position_portfolio_link_and_user_role() {
        let ap = AssetPosition::OneWay(PosInner([1, 2, 3, 4]));
        assert!(serde_json::to_string(&ap).unwrap().contains("\"type\":\"oneWay\""));

        let pls = PortfolioLinkStatus::Unlinked;
        assert_eq!(serde_json::to_string(&pls).unwrap(), "{\"type\":\"unlinked\"}");

        let ur = UserRole::SubAccount { master: Addr20([9; 20]) };
        let s = serde_json::to_string(&ur).unwrap();
        assert!(s.contains("\"role\":\"subAccount\""), "{s}");
        assert!(s.contains("\"master\""), "{s}");

        let ose = OutcomeSpecEntry {
            spec: Spec160("x".to_string(), [0; 17]),
            settle_fraction: Val8(1.0),
            details: "d".to_string(),
            question: None,
        };
        let s2 = serde_json::to_string(&ose).unwrap();
        assert!(s2.contains("\"settleFraction\""), "{s2}");
        assert!(!s2.contains("\"question\""), "{s2}");
    }
}
