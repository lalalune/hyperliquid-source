#![forbid(unsafe_code)]

//! Clean-room Rust reconstruction of 14 first-party `info-api` (`#3921`)
//! `serde_json` (`raw_value` feature) serializer FDEs in Node `#115`
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

pub mod m2 {
    use serde::ser::SerializeMap;
    use serde::Serialize;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(transparent)]
    pub struct User(pub [u8; 20]);
    impl Serialize for User {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bytes(&self.0)
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(transparent)]
    pub struct Val8(pub u64);
    impl Serialize for Val8 {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(self.0)
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(align(16))]
    pub struct Val16(pub [u64; 2]);
    impl Serialize for Val16 {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(self.0[0])
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Opaque4(pub u32);
    impl Serialize for Opaque4 {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u32(self.0)
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Map32(pub [u64; 3], pub usize);
    impl Map32 {
        #[inline]
        pub fn is_empty(&self) -> bool {
            self.1 == 0
        }
    }
    impl Serialize for Map32 {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(self.1 as u64)
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Set24(pub u64, pub u64, pub usize);
    impl Set24 {
        #[inline]
        pub fn is_empty(&self) -> bool {
            self.2 == 0
        }
    }
    impl Serialize for Set24 {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(self.2 as u64)
        }
    }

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
                m.end()
            }
        };
    }

    keep_entry!(keep_entry_str, str);
    keep_entry!(keep_entry_string, String);
    keep_entry!(keep_entry_opt_string, Option<String>);
    keep_entry!(keep_entry_vec_string, Vec<String>);
    keep_entry!(keep_entry_set24, Set24);
    keep_entry!(keep_entry_user, User);
    keep_entry!(keep_entry_vec_user, Vec<User>);
    keep_entry!(keep_entry_val8, Val8);
    keep_entry!(keep_entry_val16, Val16);
    keep_entry!(keep_entry_u32, u32);
    keep_entry!(keep_entry_bool, bool);
    keep_entry!(keep_entry_opaque4, Opaque4);
    keep_entry!(keep_entry_map32, Map32);
    keep_entry!(keep_entry_vec_val8, Vec<Val8>);
    keep_entry!(keep_entry_vec_val16, Vec<Val16>);
}

pub mod m1 {
    use super::m2::{Map32, Opaque4, Set24, User, Val16, Val8};
    use serde::ser::SerializeStruct;
    use serde::Serialize;

    /// `0x2ed73c0` (`594 B`) — `StakingLinkStatus` internally tagged enum.
    #[derive(Serialize)]
    #[serde(tag = "type", rename_all = "camelCase")]
    pub enum StakingLinkStatus {
        Requested {
            #[serde(rename = "stakingUser")]
            staking_user: User,
        },
        TradingUser {
            #[serde(rename = "stakingUser")]
            staking_user: User,
        },
        StakingUser {
            #[serde(rename = "tradingUser")]
            trading_user: User,
        },
    }

    /// `0x2ee2b20` (`214 B`) — adjacently-tagged `{ "user": ... }` payload.
    pub struct SingleUserRef<'a> {
        pub user: &'a User,
    }
    impl Serialize for SingleUserRef<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let user = self.user;
            let mut st = serializer.serialize_struct("SingleUserRef", 1)?;
            st.serialize_field("user", user)?;
            st.end()
        }
    }

    /// `0x2ee2c00` (`214 B`) — adjacently-tagged `{ "master": ... }` payload.
    pub struct SingleMasterRef<'a> {
        pub master: &'a User,
    }
    impl Serialize for SingleMasterRef<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let master = self.master;
            let mut st = serializer.serialize_struct("SingleMasterRef", 1)?;
            st.serialize_field("master", master)?;
            st.end()
        }
    }

    /// `0x2ed8660` (`214 B`) — adjacently-tagged `{ "childAddresses": ... }` payload.
    pub struct ChildAddressesRef<'a> {
        pub child_addresses: &'a Vec<User>,
    }
    impl Serialize for ChildAddressesRef<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let child_addresses = self.child_addresses;
            let mut st = serializer.serialize_struct("ChildAddressesRef", 1)?;
            st.serialize_field("childAddresses", child_addresses)?;
            st.end()
        }
    }

    /// `0x2f15560` (`214 B`) — `{ "totalNetDeposit": ... }`.
    #[derive(Serialize)]
    pub struct TotalNetDeposit {
        #[serde(rename = "totalNetDeposit")]
        pub total_net_deposit: Val8,
    }

    /// `0x2f16640` (`214 B`) — `{ "name": ... }`.
    #[derive(Serialize)]
    pub struct NamedOnly {
        pub name: String,
    }

    /// `0x2f180e0` (`214 B`) — `{ "dexToState": ... }`.
    #[derive(Serialize)]
    pub struct DexToStateOnly {
        #[serde(rename = "dexToState")]
        pub dex_to_state: Map32,
    }

    /// `0x2f052a0` (`402 B`) — `{ category, description, displayName?, keywords? }`.
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct CategoryInfo {
        pub category: String,
        pub description: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub display_name: Option<String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub keywords: Vec<String>,
    }

    /// `0x2f05440` (`360 B`) — `{ category, displayName?, keywords? }`.
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct CategoryBrief {
        pub category: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub display_name: Option<String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub keywords: Vec<String>,
    }

    /// `0x2f061b0` (`573 B`) — `Leverage` internally tagged enum (`cross` / `isolated`).
    #[derive(Serialize)]
    #[serde(tag = "type", rename_all = "camelCase")]
    pub enum Leverage {
        Cross {
            value: u32,
        },
        Isolated {
            value: u32,
            #[serde(rename = "rawUsd")]
            raw_usd: Val8,
        },
    }

    /// `0x2f0fa60` (`519 B`) — `BoleReserveInfo` 8-field struct.
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct BoleReserveInfo {
        pub borrow_yearly_rate: Val8,
        pub supply_yearly_rate: Val8,
        pub balance: Val8,
        pub utilization: Val16,
        pub oracle_px: Val16,
        pub ltv: Val8,
        pub total_supplied: Val16,
        pub total_borrowed: Val16,
    }

    /// `0x2f13010` (`357 B`) — `VaultsSummary` (`totalVaultEquity`, optional `perpsAtOpenInterestCap`, optional `leadingVaults`).
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct VaultsSummary {
        pub total_vault_equity: Val8,
        #[serde(skip_serializing_if = "Set24::is_empty")]
        pub perps_at_open_interest_cap: Set24,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub leading_vaults: Vec<Val8>,
    }

    /// `0x2f18910` (`333 B`) — `PerpMeta` (`universe`, optional `marginTables`, `collateralToken`).
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct PerpMeta {
        pub universe: Vec<Val16>,
        #[serde(skip_serializing_if = "Map32::is_empty")]
        pub margin_tables: Map32,
        pub collateral_token: Opaque4,
    }

    #[inline]
    fn is_false(b: &bool) -> bool {
        !*b
    }

    /// `0x2f16170` (`333 B`) — `PerpDexDeployer` (`deployer`, `venue`, optional `deactivated`, `subDeployers`).
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct PerpDexDeployer {
        pub deployer: User,
        pub venue: String,
        #[serde(skip_serializing_if = "is_false")]
        pub deactivated: bool,
        pub sub_deployers: Map32,
    }
}

#[inline(never)]
pub fn keep_ser_fns() -> [usize; 14] {
    [
        <m1::StakingLinkStatus as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::SingleUserRef<'_> as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::SingleMasterRef<'_> as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::TotalNetDeposit as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::NamedOnly as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::ChildAddressesRef<'_> as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::DexToStateOnly as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::CategoryInfo as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::CategoryBrief as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::Leverage as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::BoleReserveInfo as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::VaultsSummary as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::PerpMeta as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
        <m1::PerpDexDeployer as serde::Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const () as usize,
    ]
}

#[cfg(test)]
mod tests {
    use super::m1::*;
    use super::m2::*;

    fn to_json<T: serde::Serialize>(v: &T) -> String {
        let mut buf = Vec::new();
        let mut ser = serde_json::Serializer::new(&mut buf);
        v.serialize(&mut ser).expect("serialize");
        String::from_utf8(buf).expect("utf8")
    }

    #[test]
    fn staking_link_status_variants_and_single_field_wrappers() {
        let u = User([7u8; 20]);
        let j1 = to_json(&StakingLinkStatus::Requested { staking_user: u });
        assert!(j1.starts_with("{\"type\":\"requested\",\"stakingUser\":[7,"));
        let j2 = to_json(&StakingLinkStatus::TradingUser { staking_user: u });
        assert!(j2.starts_with("{\"type\":\"tradingUser\",\"stakingUser\":[7,"));
        let j3 = to_json(&StakingLinkStatus::StakingUser { trading_user: u });
        assert!(j3.starts_with("{\"type\":\"stakingUser\",\"tradingUser\":[7,"));

        assert!(to_json(&SingleUserRef { user: &u }).starts_with("{\"user\":[7,"));
        assert!(to_json(&SingleMasterRef { master: &u }).starts_with("{\"master\":[7,"));
        assert_eq!(to_json(&ChildAddressesRef { child_addresses: &vec![] }), "{\"childAddresses\":[]}");
        assert_eq!(to_json(&TotalNetDeposit { total_net_deposit: Val8(42) }), "{\"totalNetDeposit\":42}");
        assert_eq!(to_json(&NamedOnly { name: "HYPE".to_string() }), "{\"name\":\"HYPE\"}");
        assert_eq!(to_json(&DexToStateOnly { dex_to_state: Map32([0; 3], 3) }), "{\"dexToState\":3}");
    }

    #[test]
    fn category_leverage_and_bole_reserve_serialization() {
        let cat_min = CategoryInfo {
            category: "defi".into(),
            description: "desc".into(),
            display_name: None,
            keywords: vec![],
        };
        assert_eq!(to_json(&cat_min), "{\"category\":\"defi\",\"description\":\"desc\"}");

        let cat_full = CategoryBrief {
            category: "ai".into(),
            display_name: Some("AI".into()),
            keywords: vec!["ml".into()],
        };
        assert_eq!(to_json(&cat_full), "{\"category\":\"ai\",\"displayName\":\"AI\",\"keywords\":[\"ml\"]}");

        assert_eq!(to_json(&Leverage::Cross { value: 20 }), "{\"type\":\"cross\",\"value\":20}");
        assert_eq!(
            to_json(&Leverage::Isolated { value: 5, raw_usd: Val8(100) }),
            "{\"type\":\"isolated\",\"value\":5,\"rawUsd\":100}"
        );

        let bole = BoleReserveInfo {
            borrow_yearly_rate: Val8(1),
            supply_yearly_rate: Val8(2),
            balance: Val8(3),
            utilization: Val16([4, 0]),
            oracle_px: Val16([5, 0]),
            ltv: Val8(6),
            total_supplied: Val16([7, 0]),
            total_borrowed: Val16([8, 0]),
        };
        assert_eq!(
            to_json(&bole),
            "{\"borrowYearlyRate\":1,\"supplyYearlyRate\":2,\"balance\":3,\"utilization\":4,\"oraclePx\":5,\"ltv\":6,\"totalSupplied\":7,\"totalBorrowed\":8}"
        );
    }

    #[test]
    fn vaults_summary_perp_meta_and_deployer_skip_predicates() {
        let vs_min = VaultsSummary {
            total_vault_equity: Val8(99),
            perps_at_open_interest_cap: Set24(0, 0, 0),
            leading_vaults: vec![],
        };
        assert_eq!(to_json(&vs_min), "{\"totalVaultEquity\":99}");

        let vs_full = VaultsSummary {
            total_vault_equity: Val8(99),
            perps_at_open_interest_cap: Set24(0, 0, 2),
            leading_vaults: vec![Val8(1)],
        };
        assert_eq!(
            to_json(&vs_full),
            "{\"totalVaultEquity\":99,\"perpsAtOpenInterestCap\":2,\"leadingVaults\":[1]}"
        );

        let pm_min = PerpMeta {
            universe: vec![],
            margin_tables: Map32([0; 3], 0),
            collateral_token: Opaque4(0),
        };
        assert_eq!(to_json(&pm_min), "{\"universe\":[],\"collateralToken\":0}");

        let dep_active = PerpDexDeployer {
            deployer: User([1u8; 20]),
            venue: "xyz".into(),
            deactivated: false,
            sub_deployers: Map32([0; 3], 0),
        };
        assert!(!to_json(&dep_active).contains("deactivated"));

        let dep_off = PerpDexDeployer {
            deployer: User([1u8; 20]),
            venue: "xyz".into(),
            deactivated: true,
            sub_deployers: Map32([0; 3], 1),
        };
        assert!(to_json(&dep_off).contains("\"deactivated\":true"));
    }
}
