//! Records of the clearinghouse, the bridge and staking as the node's third code region writes them. The keys, their order, the
//! offsets and the callees are the node's; field types that are written by separate functions are stand-ins.
#![allow(non_snake_case)]
use crate::defaults::is_default;
use crate::numbers::*;
use crate::parts::*;
use crate::record;
use serde::{Serialize, Serializer};
use serde_json::ser::{Formatter, PrettyFormatter};

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Time(pub chrono::NaiveDateTime);
#[derive(Serialize, Clone, Copy, Default, PartialEq)]
pub struct Signed(pub i64);
#[derive(Clone, Copy, PartialEq)]
pub struct Delta(pub i64);
impl Serialize for Delta { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_i64(self.0) } }
#[derive(Serialize, Clone, Copy)]
pub struct Limit(pub u8);
#[derive(Serialize, Clone, Copy)]
pub struct Scale(pub u64);
#[derive(Serialize, Clone, Copy)]
pub struct Clamp(pub u64);
record! {
    /// Clearinghouse.
    Clearinghouse {
        meta: Far<12, 1>,
        user_states: UserStates,
        oracle: Far<54, 2>,
        daily_exchange_scaled_and_raw_vlms: List<4, 1>,
        override_max_signed_distances_from_oracle: List<4, 2>,
        isolated_external: List<4, 2>,
        isolated_oracle: List<4, 2>,
        moh: Far<38, 3>,
        total_net_deposit: Delta,
        total_non_bridge_deposit: Ntl,
        adl_shortfall_remaining: Ntl,
        bridge2_withdraw_fee: Ntl,
        halted_assets: List<3, 3>,
        usdc_ntl_scale: Scale,
        znfn: Ntl,
        last_set_global_time: Time,
        lnsgt: Time,
        perform_auto_deleveraging: bool,
        max_withdraw_leverage: Limit,
    }
    writes meta user_states oracle total_net_deposit total_non_bridge_deposit perform_auto_deleveraging adl_shortfall_remaining
        bridge2_withdraw_fee daily_exchange_scaled_and_raw_vlms halted_assets override_max_signed_distances_from_oracle
        max_withdraw_leverage last_set_global_time lnsgt usdc_ntl_scale isolated_external isolated_oracle moh znfn
}
/// The set of users with the same writer behind a newtype.
#[derive(Serialize)]
pub struct Returns(pub Seq<3, 7>);
record! {
    /// User states of a clearinghouse.
    UserStates {
        user_to_state: Seq<9, 4>,
        open_order_tracker: Far<9, 5>,
        asset_to_oi_szi: List<4, 6>,
        users_with_positions: Seq<3, 7>,
        ar: Returns,
        check_all_users_for_liquidatables: bool,
    }
    writes user_to_state users_with_positions check_all_users_for_liquidatables asset_to_oi_szi open_order_tracker ar
}
record! {
    /// Bridge.
    Bridge {
        r: Release,
        eth_id_to_deposit_votes: Far<9, 8>,
        dvp: List<4, 9>,
        withdrawal_signatures: Far<7, 10>,
        withdrawal_finalized_votes: Far<7, 11>,
        validator_set_signatures: Far<7, 12>,
        validator_set_finalized_votes: Far<7, 13>,
        finished_deposits_data: List<4, 14>,
        dvs: List<4, 15>,
        finished_withdrawal_to_time: List<4, 16>,
        dvpd: Far<1, 20>,
        bal: Ntl,
        last_pruned_deposit_block_number: u64,
        lfd: Option<Time>,
        oaw: bool,
    }
    writes eth_id_to_deposit_votes finished_deposits_data dvp dvpd dvs lfd withdrawal_signatures withdrawal_finalized_votes
        finished_withdrawal_to_time validator_set_signatures validator_set_finalized_votes bal last_pruned_deposit_block_number oaw r
}
record! {
    /// Funding settings.
    FundingRates {
        override_impact_usd: Seq<9, 17>,
        perp_to_funding_multiplier: List<9, 18>,
        perp_to_funding_interest_rate: List<9, 18>,
        perp_to_funding_clamp: List<9, 18>,
        asset_to_premiums: List<4, 19>,
        default_clamp: Clamp,
        default_impact_usd: Ntl,
        hl_only_perps: List<3, 3>,
        use_binance_formula: bool,
    }
    writes asset_to_premiums override_impact_usd default_clamp default_impact_usd hl_only_perps use_binance_formula
        perp_to_funding_multiplier perp_to_funding_interest_rate perp_to_funding_clamp
}
/// An amount since a time.
#[derive(Serialize)]
pub struct Since { pub t: Time, pub w: Wei }
/// A two-step release: `b`, or `c` with two amounts.
#[derive(Serialize)]
pub enum Release { #[serde(rename = "b")] Open, #[serde(rename = "c")] Counting { i: Ntl, a: Ntl } }
/// Leverage: cross with a factor, or isolated with a factor and raw USD.
#[derive(Serialize, PartialEq)]
pub enum Margin { #[serde(rename = "C")] Cross(Factor), #[serde(rename = "I")] Isolated { l: Factor, u: Delta } }
impl Default for Margin { fn default() -> Self { Margin::Cross(Factor(std::num::NonZeroU32::new(20).unwrap())) } }
#[derive(Serialize, Default, PartialEq)]
pub struct Funding {
    #[serde(skip_serializing_if = "is_default")] pub a: Signed,
    #[serde(skip_serializing_if = "is_default")] pub o: Signed,
    #[serde(skip_serializing_if = "is_default")] pub c: Signed,
}
/// A position: size, leverage, margin table, funding and entry value.
#[derive(Serialize, PartialEq)]
pub struct Position {
    #[serde(skip_serializing_if = "is_default")] pub s: Signed,
    #[serde(skip_serializing_if = "is_default")] pub l: Margin,
    #[serde(skip_serializing_if = "is_default")] pub M: Table,
    #[serde(skip_serializing_if = "is_default")] pub f: Funding,
    #[serde(skip_serializing_if = "is_default")] pub e: Ntl,
}
record! {
    /// Second users of the field writers that the records above share with other parts of the node.
    Others { a: List<4, 6>, b: List<4, 9>, c: List<4, 14>, d: List<4, 19>, e: Clamp, f: Time, g: u64, h: Wei, i: Factor, j: Table, k: Option<Time>, }
    writes a b c d e f g h i j k
}
record! {
    /// The same users again under other keys.
    Others2 { a2: List<4, 6>, b2: List<4, 9>, c2: List<4, 14>, d2: List<4, 19>, e2: Clamp, f2: Time, g2: u64, h2: Wei, i2: Factor, j2: Table, k2: Ntl, l2: bool, m2: Option<Time>, }
    writes a2 b2 c2 d2 e2 f2 g2 h2 i2 j2 k2 l2 m2
}
/// A direct user of the closing bracket keeps `end_object` a separate function.
#[inline(never)]
pub fn close(f: &mut PrettyFormatter<'static>, w: &mut &mut Vec<u8>) -> std::io::Result<()> { f.end_object(w) }
