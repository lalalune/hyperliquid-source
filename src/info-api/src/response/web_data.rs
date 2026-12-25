//! The `webData2` and `webData3` replies of node #115, selector arms 1 and 2 of `0x2f00c30`.
//!
//! Arm 1 passes a boxed 0x248-byte value to `0x2efce50`, whose object writer is `0x2f13180`.
//! Arm 2 passes 0x68 bytes inline to `0x2ef58e0` -> `0x2f134b0`. Key order, the fields that
//! are left out and the `null` cases below come from complete bodies interpreted in
//! `RE-015-i3921-info-reply-bytes-115`. [`WebUserTables`] models the state reader `0x2b807f0`
//! of the user fields of both replies, and [`WebData2Reply::new`] what the `webData2` reader
//! `0x2b7d0a0` adds to them; evidence in `RE-015-i3921-web-data-state-115`.

use std::collections::{BTreeMap, BTreeSet};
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

/// The user `0x7c93a9` of #115. Like the zero user it is looked up as another user.
const REPLACED_USER: [u8; 20] = [
    0x4f, 0xae, 0xc9, 0x3f, 0xf9, 0x8a, 0xb5, 0x8b, 0xac, 0xb9, 0x3d, 0xda, 0x55, 0x0b, 0xcb, 0x82,
    0x94, 0xe5, 0x90, 0xee,
];

/// The users that `0x2b7d0a0`, `0x2b807f0` and `0x2b80e80` replace by the user of the lazy cell
/// `0x64fda20` before they look anything up. The reply still names the user of the request.
pub fn is_replaced_user(user: &[u8; 20]) -> bool {
    *user == [0; 20] || *user == REPLACED_USER
}

/// One row of the user table (exchange `+0x14d8`), as far as the web replies read it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WebUserRow {
    /// Row `+0x10`, in cents.
    pub ledger_cents: i64,
    /// Row `+0x3c`, 0 to 4.
    pub account_class: u8,
}

/// The exchange state that `0x2b807f0` reads for one user of `webData2` and `webData3`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebUserTables {
    /// Exchange time `+0x60`, in milliseconds since 1970.
    pub time_ms: i64,
    /// User to agent address and expiry (`+0x4660`).
    pub agents: BTreeMap<[u8; 20], ([u8; 20], Option<i64>)>,
    /// `+0x648`.
    pub spot_dusting_opt_outs: BTreeSet<[u8; 20]>,
    /// `+0x14d8`.
    pub users: BTreeMap<[u8; 20], WebUserRow>,
    /// The keys of the vault map `+0x1588`.
    pub vaults: BTreeSet<[u8; 20]>,
    /// `+0x7b8` and `+0x7b9`.
    pub portfolio_margin_disabled: bool,
    pub dex_abstraction_disabled: bool,
    /// The user of the lazy cell `0x64fda20`, which #115 looks up in place of the zero user and
    /// of the one at `0x7c93a9`. The constructor `0x4230ba0` draws its 20 bytes at run time.
    pub placeholder_user: [u8; 20],
}

impl WebUserTables {
    /// The nine user fields of both replies. The reply names `user` even when another user is
    /// looked up (`0x2b80dea`).
    pub fn user_state(&self, user: [u8; 20]) -> WebData3UserState {
        let key = if is_replaced_user(&user) {
            self.placeholder_user
        } else {
            user
        };
        let agent = self.agents.get(&key);
        let row = self.users.get(&key).copied().unwrap_or_default();
        let since_1970 = |ms: i64| ms.max(0) as u64;
        let (dex_abstraction_enabled, abstraction) = match row.account_class {
            4 if self.portfolio_margin_disabled => (Some(false), SubAccountAbstraction::Disabled),
            4 => (Some(false), SubAccountAbstraction::PortfolioMargin),
            _ if self.dex_abstraction_disabled => (Some(false), SubAccountAbstraction::Disabled),
            0 => (None, SubAccountAbstraction::Default),
            1 => (Some(false), SubAccountAbstraction::Disabled),
            2 => (Some(true), SubAccountAbstraction::DexAbstraction),
            _ => (Some(false), SubAccountAbstraction::UnifiedAccount),
        };
        WebData3UserState {
            agent_address: agent.map(|(address, _)| *address),
            agent_valid_until: agent.and_then(|(_, until)| *until).map(since_1970),
            cum_ledger: row.ledger_cents as f64 / 100.0,
            server_time: since_1970(self.time_ms),
            is_vault: self.vaults.contains(&key),
            user,
            opt_out_of_spot_dusting: self.spot_dusting_opt_outs.contains(&key),
            dex_abstraction_enabled,
            abstraction,
        }
    }
}

/// The eight users that `0x421a520` lists.
const LISTED_USERS: [[u8; 20]; 8] = [
    [0x01, 0x04, 0x61, 0xc1, 0x4e, 0x14, 0x6a, 0xc3, 0x5f, 0xe4, 0x22, 0x71, 0xbd, 0xc1, 0x13, 0x4e, 0xe3, 0x1c, 0x70, 0x3a],
    [0x31, 0xca, 0x83, 0x95, 0xcf, 0x83, 0x7d, 0xe0, 0x8b, 0x24, 0xda, 0x3f, 0x66, 0x0e, 0x77, 0x76, 0x1d, 0xfb, 0x97, 0x4b],
    [0x76, 0x84, 0x84, 0xf7, 0xe2, 0xeb, 0xb6, 0x75, 0xc5, 0x78, 0x38, 0x36, 0x6c, 0x02, 0xae, 0x99, 0xba, 0x2a, 0x9b, 0x08],
    [0xc6, 0x4c, 0xc0, 0x0b, 0x46, 0x10, 0x1b, 0xd4, 0x0a, 0xa1, 0xc3, 0x12, 0x11, 0x95, 0xe8, 0x5c, 0x0b, 0x09, 0x18, 0xd8],
    [0x07, 0xbe, 0xd5, 0xc0, 0x83, 0x06, 0xe0, 0x26, 0x79, 0x7e, 0x5e, 0xa9, 0x3c, 0x29, 0x3a, 0xbc, 0x56, 0x73, 0xc2, 0xad],
    [0x93, 0xe2, 0x55, 0x1d, 0x82, 0x1d, 0xda, 0x10, 0x80, 0xa3, 0x72, 0xf0, 0xb0, 0x4b, 0x86, 0x46, 0x83, 0x20, 0x33, 0x3d],
    [0xa1, 0x50, 0x99, 0xa3, 0x0b, 0xbf, 0x2e, 0x68, 0x94, 0x2d, 0x6f, 0x4c, 0x43, 0xd7, 0x0d, 0x04, 0xfa, 0xea, 0xb0, 0xa0],
    [0xdf, 0xc2, 0x4b, 0x07, 0x7b, 0xc1, 0x42, 0x5a, 0xd1, 0xde, 0xa7, 0x5b, 0xcb, 0x6f, 0x81, 0x58, 0xe1, 0x0d, 0xf3, 0x03],
];

/// How many open orders `webData2` returns at most (`0x2b7dda4`..`0x2b7ddf0`): 100 for a vault
/// with child vaults, a listed user and the all-ones user, 2000 for everybody else.
pub fn web_data2_open_order_limit(user: &[u8; 20], child_vaults: usize) -> usize {
    if child_vaults != 0 || LISTED_USERS.contains(user) || *user == [0xff; 20] {
        100
    } else {
        2000
    }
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

/// Finished replies that `webData2` nests. The reader makes each value with the function of
/// the request of that name: `0x2b91f90` (`0x2b7e257`), `0x2c6f300` (`0x2b7daf3`) and
/// `0x296a390` in mode 1 (`0x2b7e760`).
#[derive(Clone, Copy, Debug)]
pub struct WebData2Nested<'a> {
    pub clearinghouse_state: &'a str,
    /// `frontendOpenOrders`, cut at [`web_data2_open_order_limit`].
    pub open_orders: &'a str,
    /// `spotClearinghouseState`, or `None` if it has neither balances nor escrows.
    pub spot_state: Option<&'a str>,
}

impl WebData2Reply {
    /// The reply of `0x2b7d0a0` for a user without vaults, orders, TWAPs and spot balances. `/info` never carries asset contexts: the reader stores two empty vectors
    /// (`0x2b7e8b6`, `0x2b7e6d2`) and the service passes its box on unchanged (`0x2973fca`).
    pub fn new(
        user: &WebData3UserState,
        clearinghouse_state: ClearinghouseStateReply,
        meta: PerpMetaSnapshot,
        perps_at_open_interest_cap: BTreeSet<String>,
    ) -> Self {
        Self {
            clearinghouse_state,
            agent_address: user.agent_address,
            agent_valid_until: user.agent_valid_until,
            cum_ledger: user.cum_ledger,
            meta,
            server_time: user.server_time,
            is_vault: user.is_vault,
            user: user.user,
            opt_out_of_spot_dusting: user.opt_out_of_spot_dusting,
            perps_at_open_interest_cap,
            ..Self::default()
        }
    }

    pub fn to_json(&self) -> String {
        let spot = &self.spot_state;
        let spot = (!spot.balances.is_empty() || !spot.evm_escrows.is_empty())
            .then(|| spot_clearinghouse_state_wire_json(spot));
        self.to_json_with(WebData2Nested {
            clearinghouse_state: &clearinghouse_state_wire_json(&self.clearinghouse_state),
            open_orders: &frontend_open_orders_json(&self.open_orders),
            spot_state: spot.as_deref(),
        })
    }

    /// The reply around finished nested replies; the fields of the same name are not used.
    pub fn to_json_with(&self, nested: WebData2Nested) -> String {
        let mut out = String::from(r#"{"clearinghouseState":"#);
        out.push_str(nested.clearinghouse_state);
        out.push_str(r#","leadingVaults":"#);
        out.push_str(&leading_vaults_json(&self.leading_vaults));
        out.push(',');
        write_amount(&mut out, "totalVaultEquity", self.total_vault_equity);
        out.push_str(r#","openOrders":"#);
        out.push_str(nested.open_orders);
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
        if let Some(spot_state) = nested.spot_state {
            out.push_str(r#","spotState":"#);
            out.push_str(spot_state);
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
