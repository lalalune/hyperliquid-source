//! The stored orders that the new marks of node #115's risk step trigger: `0x2bf4302..0x2bf5817` of
//! `0x2bf2ed0`, between the samples of the books and the TWAPs.
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Evidence: `research/work-items/RE-007-node115-i3916-risk-step-whole`, which interprets the target's bytes
//! for the whole step. The scan and the activation have their own packets (`RE-006-i3915-trailing-scan` and
//! `RE-006-i3915-trigger-activation`). Names are inferred, but for `dex_abstraction_enabled`.

use clearinghouse::margin_user_state::HIP3_PERP_ASSET_STRIDE;
use node115_assets::PerpAsset;

use crate::dex_risk::{RiskHost, Site, StepStop};

/// How the collateral of an order's owner gets to the DEX of the order (`0x2bf4844..0x2bf49d0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    /// It is there.
    Direct,
    /// Class 3 and more: `0x2a88af0` brings it, and what is left goes back afterwards.
    Gathered,
    /// Class 2 on a named DEX: it is moved there and back as a whole.
    Moved,
}

fn way(at: &Site<'_>, class: u8) -> Way {
    let [others, four] = at.exchange.risk.unchecked;
    match class {
        4 if four => Way::Direct,
        4 => Way::Gathered,
        _ if others => Way::Direct,
        0 | 1 => Way::Direct,
        2 if at.dex.0 == 0 || !at.exchange.global_settings.dex_abstraction_enabled => Way::Direct,
        2 => Way::Moved,
        _ => Way::Gathered,
    }
}

/// All books are scanned before the first order is activated, and all orders are activated before the first
/// fill is settled.
pub(crate) fn trigger_orders<H: RiskHost>(at: &mut Site<'_>, host: &mut H) -> Result<(), StepStop> {
    let dex = at.dex.0 as u64;
    let first = dex * HIP3_PERP_ASSET_STRIDE as u64;
    let count = at.row()?.perp_meta.universe.len() as u64;
    let mut scans = Vec::new();
    for asset in first..first + count {
        scans.extend(host.scan(at, PerpAsset(asset)).map_err(StepStop::Scan)?);
    }
    let mut executed = Vec::new();
    for scan in &scans {
        for &(user, oid) in &scan.selected {
            let class = host.class(&user);
            let token = at.row()?.quote_token.0;
            // Token 0 lies on the main DEX and every other one in the spot account.
            let home = (token == 0).then_some(0);
            let fills = match way(at, class) {
                Way::Direct => host.activate(at, scan, &user, oid),
                Way::Gathered => {
                    let windows = &mut at.accounts.windows;
                    windows.accepted = windows.accepted.saturating_add(1);
                    let own = windows.users.entry(user).or_default();
                    own.accepted = own.accepted.saturating_add(1);
                    host.gather(at, &user, token, class == 4);
                    let fills = host.activate(at, scan, &user, oid);
                    if class == 4 {
                        host.release(at, &user, token);
                    } else {
                        host.transfer(at, &user, token, Some(dex), None);
                    }
                    fills
                }
                Way::Moved => {
                    host.transfer(at, &user, token, home, Some(dex));
                    let fills = host.activate(at, scan, &user, oid);
                    // 0x2bf4f0e: read again.
                    if at.exchange.global_settings.dex_abstraction_enabled {
                        host.transfer(at, &user, token, Some(dex), home);
                    }
                    fills
                }
            };
            executed.extend(fills.map(|fills| (scan.asset, fills)));
        }
    }
    for (asset, fills) in executed {
        host.settle(at, asset, fills);
    }
    host.drain(at);
    Ok(())
}
