//! The `webData2` and `webData3` replies of node #115, selector arms 1 and 2 of `0x2f00c30`.
//!
//! Arm 1 passes a boxed 0x248-byte value to `0x2efce50`, whose object writer is `0x2f13180`.
//! Arm 2 passes 0x68 bytes inline to `0x2ef58e0` -> `0x2f134b0`. Key order, the fields that
//! are left out and the `null` cases below come from complete bodies interpreted in
//! `RE-015-i3921-info-reply-bytes-115`. The state queries that fill these values
//! (`0x2b7d0a0` for `webData2`) are not modelled here.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::extended::{
    clearinghouse_state_wire_json, frontend_open_orders_json, leading_vaults_json,
    perps_at_open_interest_cap_json, spot_clearinghouse_state_wire_json, write_0x_addr,
    write_json_str, write_opt_0x_addr, ClearinghouseStateReply, FrontendOpenOrderSnapshot,
    LeadingVaultEntry, OrderSide, SpotStateWireReply, SubAccountAbstraction,
};
use super::wire_amount;
use crate::handler::{perp_meta_snapshot_json, PerpMetaSnapshot};

fn write_amount(out: &mut String, key: &str, value: f64) {
    let _ = write!(out, r#""{key}":"{}""#, wire_amount(value));
}

fn write_opt_amount(out: &mut String, key: &str, value: Option<f64>) {
    match value {
        Some(v) => write_amount(out, key, v),
        None => {
            let _ = write!(out, r#""{key}":null"#);
        }
    }
}

fn write_opt_u64(out: &mut String, key: &str, value: Option<u64>) {
    let _ = match value {
        Some(v) => write!(out, r#""{key}":{v}"#),
        None => write!(out, r#""{key}":null"#),
    };
}

/// Perp asset context (0x78 B, writer `0x2ed7ce0`). Every key is always written.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PerpAssetCtx {
    pub funding: f64,
    pub open_interest: f64,
    pub prev_day_px: f64,
    pub day_ntl_vlm: f64,
    pub premium: Option<f64>,
    pub oracle_px: f64,
    pub mark_px: Option<f64>,
    pub mid_px: Option<f64>,
    pub impact_pxs: Option<[f64; 2]>,
    pub day_base_vlm: f64,
}

impl PerpAssetCtx {
    pub fn write_json(&self, out: &mut String) {
        out.push('{');
        write_amount(out, "funding", self.funding);
        out.push(',');
        write_amount(out, "openInterest", self.open_interest);
        out.push(',');
        write_amount(out, "prevDayPx", self.prev_day_px);
        out.push(',');
        write_amount(out, "dayNtlVlm", self.day_ntl_vlm);
        out.push(',');
        write_opt_amount(out, "premium", self.premium);
        out.push(',');
        write_amount(out, "oraclePx", self.oracle_px);
        out.push(',');
        write_opt_amount(out, "markPx", self.mark_px);
        out.push(',');
        write_opt_amount(out, "midPx", self.mid_px);
        match self.impact_pxs {
            Some([bid, ask]) => {
                let _ = write!(
                    out,
                    r#","impactPxs":["{}","{}"],"#,
                    wire_amount(bid),
                    wire_amount(ask)
                );
            }
            None => out.push_str(r#","impactPxs":null,"#),
        }
        write_amount(out, "dayBaseVlm", self.day_base_vlm);
        out.push('}');
    }
}

/// Spot asset context (0x58 B, writer `0x2ed7f30`). Only `midPx` can be `null`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SpotAssetCtx {
    pub prev_day_px: f64,
    pub day_ntl_vlm: f64,
    pub mark_px: f64,
    pub mid_px: Option<f64>,
    pub circulating_supply: f64,
    pub coin: String,
    pub total_supply: f64,
    pub day_base_vlm: f64,
}

impl SpotAssetCtx {
    pub fn write_json(&self, out: &mut String) {
        out.push('{');
        write_amount(out, "prevDayPx", self.prev_day_px);
        out.push(',');
        write_amount(out, "dayNtlVlm", self.day_ntl_vlm);
        out.push(',');
        write_amount(out, "markPx", self.mark_px);
        out.push(',');
        write_opt_amount(out, "midPx", self.mid_px);
        out.push(',');
        write_amount(out, "circulatingSupply", self.circulating_supply);
        out.push_str(r#","coin":"#);
        write_json_str(out, &self.coin);
        out.push(',');
        write_amount(out, "totalSupply", self.total_supply);
        out.push(',');
        write_amount(out, "dayBaseVlm", self.day_base_vlm);
        out.push('}');
    }
}

/// Price trigger of a running TWAP (`0x2ed89f0`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TwapTrigger {
    pub px: f64,
    pub above: bool,
}

/// TWAP state (0x78 B, writer `0x2ed8740`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TwapStateReply {
    pub coin: String,
    pub user: [u8; 20],
    pub side: OrderSide,
    pub sz: f64,
    pub executed_sz: f64,
    pub executed_ntl: f64,
    pub minutes: u64,
    pub reduce_only: bool,
    pub randomize: bool,
    pub timestamp: u64,
    pub trigger: Option<TwapTrigger>,
    pub stop_px: Option<f64>,
}

impl TwapStateReply {
    pub fn write_json(&self, out: &mut String) {
        out.push_str(r#"{"coin":"#);
        write_json_str(out, &self.coin);
        out.push_str(r#","user":"#);
        write_0x_addr(out, &self.user);
        let _ = write!(
            out,
            r#","side":"{}","sz":"{}","executedSz":"{}","executedNtl":"{}","minutes":{},"reduceOnly":{},"randomize":{},"timestamp":{},"#,
            self.side.as_wire_str(),
            wire_amount(self.sz),
            wire_amount(self.executed_sz),
            wire_amount(self.executed_ntl),
            self.minutes,
            self.reduce_only,
            self.randomize,
            self.timestamp,
        );
        match &self.trigger {
            Some(t) => {
                out.push_str(r#""trigger":{"#);
                write_amount(out, "px", t.px);
                let _ = write!(out, r#","above":{}}},"#, t.above);
            }
            None => out.push_str(r#""trigger":null,"#),
        }
        write_opt_amount(out, "stopPx", self.stop_px);
        out.push('}');
    }
}

fn write_rows<T>(out: &mut String, rows: &[T], write: impl Fn(&T, &mut String)) {
    out.push('[');
    for (i, row) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        write(row, out);
    }
    out.push(']');
}

/// The `webData2` reply (0x248 B, writer `0x2f13180`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WebData2Reply {
    pub clearinghouse_state: ClearinghouseStateReply,
    pub leading_vaults: Vec<LeadingVaultEntry>,
    pub total_vault_equity: f64,
    pub open_orders: Vec<FrontendOpenOrderSnapshot>,
    pub agent_address: Option<[u8; 20]>,
    pub agent_valid_until: Option<u64>,
    pub cum_ledger: f64,
    pub meta: PerpMetaSnapshot,
    pub asset_ctxs: Vec<PerpAssetCtx>,
    pub server_time: u64,
    pub is_vault: bool,
    pub user: [u8; 20],
    /// `[id, state]` pairs in the stored order of the node's map (ring or tree).
    pub twap_states: Vec<(u64, TwapStateReply)>,
    /// Left out when it has neither balances nor escrows, whatever its other fields hold
    /// (`0x2f133a7`..`0x2f133b1`).
    pub spot_state: SpotStateWireReply,
    pub spot_asset_ctxs: Vec<SpotAssetCtx>,
    pub opt_out_of_spot_dusting: bool,
    pub perps_at_open_interest_cap: BTreeSet<String>,
}

impl WebData2Reply {
    pub fn to_json(&self) -> String {
        let mut out = String::from(r#"{"clearinghouseState":"#);
        out.push_str(&clearinghouse_state_wire_json(&self.clearinghouse_state));
        out.push_str(r#","leadingVaults":"#);
        out.push_str(&leading_vaults_json(&self.leading_vaults));
        out.push(',');
        write_amount(&mut out, "totalVaultEquity", self.total_vault_equity);
        out.push_str(r#","openOrders":"#);
        out.push_str(&frontend_open_orders_json(&self.open_orders));
        out.push_str(r#","agentAddress":"#);
        write_opt_0x_addr(&mut out, self.agent_address.as_ref());
        out.push(',');
        write_opt_u64(&mut out, "agentValidUntil", self.agent_valid_until);
        out.push(',');
        write_amount(&mut out, "cumLedger", self.cum_ledger);
        out.push_str(r#","meta":"#);
        out.push_str(&perp_meta_snapshot_json(&self.meta));
        out.push_str(r#","assetCtxs":"#);
        write_rows(&mut out, &self.asset_ctxs, PerpAssetCtx::write_json);
        let _ = write!(
            out,
            r#","serverTime":{},"isVault":{},"user":"#,
            self.server_time, self.is_vault
        );
        write_0x_addr(&mut out, &self.user);
        out.push_str(r#","twapStates":"#);
        write_rows(&mut out, &self.twap_states, |(id, state), out| {
            let _ = write!(out, "[{id},");
            state.write_json(out);
            out.push(']');
        });
        if !self.spot_state.balances.is_empty() || !self.spot_state.evm_escrows.is_empty() {
            out.push_str(r#","spotState":"#);
            out.push_str(&spot_clearinghouse_state_wire_json(&self.spot_state));
        }
        if !self.spot_asset_ctxs.is_empty() {
            out.push_str(r#","spotAssetCtxs":"#);
            write_rows(&mut out, &self.spot_asset_ctxs, SpotAssetCtx::write_json);
        }
        if self.opt_out_of_spot_dusting {
            out.push_str(r#","optOutOfSpotDusting":true"#);
        }
        if !self.perps_at_open_interest_cap.is_empty() {
            out.push_str(r#","perpsAtOpenInterestCap":"#);
            out.push_str(&perps_at_open_interest_cap_json(&self.perps_at_open_interest_cap));
        }
        out.push('}');
        out
    }
}

/// `userState` of `webData3` (0x50 B, writer `0x2f12e00`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct WebData3UserState {
    pub agent_address: Option<[u8; 20]>,
    pub agent_valid_until: Option<u64>,
    pub cum_ledger: f64,
    pub server_time: u64,
    pub is_vault: bool,
    pub user: [u8; 20],
    pub opt_out_of_spot_dusting: bool,
    /// Written when present, also when it is `false` (`0x2f12f5a`).
    pub dex_abstraction_enabled: Option<bool>,
    /// Left out when it is `Default` (`0x2f12f75`).
    pub abstraction: SubAccountAbstraction,
}

/// One `perpDexStates` row of `webData3` (0x38 B, writer `0x2f13010`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WebData3PerpDexState {
    pub total_vault_equity: f64,
    pub perps_at_open_interest_cap: BTreeSet<String>,
    pub leading_vaults: Vec<LeadingVaultEntry>,
}

/// The `webData3` reply (0x68 B, writer `0x2f134b0`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WebData3Reply {
    pub user_state: WebData3UserState,
    pub perp_dex_states: Vec<WebData3PerpDexState>,
}

impl WebData3Reply {
    pub fn to_json(&self) -> String {
        let u = &self.user_state;
        let mut out = String::from(r#"{"userState":{"agentAddress":"#);
        write_opt_0x_addr(&mut out, u.agent_address.as_ref());
        out.push(',');
        write_opt_u64(&mut out, "agentValidUntil", u.agent_valid_until);
        out.push(',');
        write_amount(&mut out, "cumLedger", u.cum_ledger);
        let _ = write!(
            out,
            r#","serverTime":{},"isVault":{},"user":"#,
            u.server_time, u.is_vault
        );
        write_0x_addr(&mut out, &u.user);
        if u.opt_out_of_spot_dusting {
            out.push_str(r#","optOutOfSpotDusting":true"#);
        }
        if let Some(enabled) = u.dex_abstraction_enabled {
            let _ = write!(out, r#","dexAbstractionEnabled":{enabled}"#);
        }
        if u.abstraction != SubAccountAbstraction::Default {
            out.push_str(r#","abstraction":"#);
            write_json_str(&mut out, u.abstraction.wire_name());
        }
        out.push_str(r#"},"perpDexStates":"#);
        write_rows(&mut out, &self.perp_dex_states, |dex, out| {
            out.push('{');
            write_amount(out, "totalVaultEquity", dex.total_vault_equity);
            if !dex.perps_at_open_interest_cap.is_empty() {
                out.push_str(r#","perpsAtOpenInterestCap":"#);
                out.push_str(&perps_at_open_interest_cap_json(&dex.perps_at_open_interest_cap));
            }
            if !dex.leading_vaults.is_empty() {
                out.push_str(r#","leadingVaults":"#);
                out.push_str(&leading_vaults_json(&dex.leading_vaults));
            }
            out.push('}');
        });
        out.push('}');
        out
    }
}
