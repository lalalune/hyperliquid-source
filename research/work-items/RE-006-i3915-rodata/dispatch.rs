//! Two dispatch-only projections of the #115 orderbook insert loop.
//! No input data or addresses from the node are embedded.
use node115_orderbook::tif_name_codec::Tif;

#[derive(Debug, PartialEq)]
pub enum TakerRoute {
    Continue(bool),
    RejectPostOnly(u64, u64),
    RejectImmediate,
}

#[inline(never)]
fn post_only(crosses: bool, bid: u64, ask: u64) -> TakerRoute {
    if crosses {
        TakerRoute::RejectPostOnly(bid, ask)
    } else {
        TakerRoute::Continue(false)
    }
}

#[inline(never)]
fn immediate(crosses: bool) -> TakerRoute {
    if crosses {
        TakerRoute::Continue(true)
    } else {
        TakerRoute::RejectImmediate
    }
}

// The BBO words are carried through, with no claim about the Option<Px> niche.
#[unsafe(no_mangle)]
pub fn route_tif(tif: Tif, crosses: bool, bid: u64, ask: u64) -> TakerRoute {
    match tif {
        Tif::Alo => post_only(crosses, bid, ask),
        Tif::Ioc | Tif::FrontendMarket | Tif::LiquidationMarket => immediate(crosses),
        Tif::Gtc => TakerRoute::Continue(false),
    }
}

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum MakerOutcome {
    Margin,
    ReduceOnly,
    SelfTrade,
    Skip,
}

// Observed row sizes and field offsets only. The grouping into Rust types
// is inferred. How the engine selects an outcome is outside this projection.
type Owner = [u8; 20];
#[repr(C)]
pub struct MakerKey {
    id: u64,
    owner: Owner,
}
#[repr(C)]
pub struct Status {
    id: u64,
    owner: Owner,
    tag: u8,
}
#[repr(C)]
pub struct Cancel {
    key: MakerKey,
    tag: u8,
}

#[unsafe(no_mangle)]
pub fn route_maker(
    outcome: MakerOutcome,
    status: &mut Vec<Status>,
    cancellations: &mut Vec<Cancel>,
    owner_ids: &mut Vec<u64>,
    key: MakerKey,
) {
    let id = key.id;
    match outcome {
        MakerOutcome::Margin => status.push(Status { id, owner: key.owner, tag: 2 }),
        MakerOutcome::ReduceOnly => cancellations.push(Cancel { key, tag: 10 }),
        MakerOutcome::SelfTrade => cancellations.push(Cancel { key, tag: 9 }),
        MakerOutcome::Skip => return,
    }
    owner_ids.push(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn tif_paths() {
        for crosses in [false, true] {
            for tif in [Tif::Ioc, Tif::FrontendMarket, Tif::LiquidationMarket] {
                let result = if crosses {
                    TakerRoute::Continue(true)
                } else {
                    TakerRoute::RejectImmediate
                };
                assert_eq!(route_tif(tif, crosses, 7, 11), result);
            }
            assert_eq!(route_tif(Tif::Gtc, crosses, 7, 11), TakerRoute::Continue(false));
        }
        assert_eq!(route_tif(Tif::Alo, false, 7, 11), TakerRoute::Continue(false));
        assert_eq!(route_tif(Tif::Alo, true, 7, 11), TakerRoute::RejectPostOnly(7, 11));
    }

    #[test]
    fn outcome_paths() {
        assert_eq!((size_of::<Status>(), offset_of!(Status, tag)), (32, 28));
        assert_eq!((size_of::<Cancel>(), offset_of!(Cancel, tag)), (40, 32));
        let mut status = Vec::new();
        let mut cancels = Vec::new();
        let mut ids = Vec::new();
        let owner = [42; 20];
        for outcome in [MakerOutcome::Margin, MakerOutcome::ReduceOnly,
                        MakerOutcome::SelfTrade, MakerOutcome::Skip] {
            route_maker(outcome, &mut status, &mut cancels, &mut ids,
                        MakerKey { id: outcome as u64 + 10, owner });
        }
        assert_eq!(ids, [10, 11, 12]);
        assert_eq!(status.len(), 1);
        assert_eq!((status[0].tag, status[0].owner, status[0].id), (2, owner, 10));
        assert_eq!(cancels.len(), 2);
        for (row, tag, id) in [(&cancels[0], 10, 11), (&cancels[1], 9, 12)] {
            assert_eq!((row.tag, row.key.owner, row.key.id), (tag, owner, id));
        }
    }
}
