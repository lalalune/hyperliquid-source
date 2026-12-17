//! Normal and priority group result collection on Linux node #115.
//! See RE-010-node115-exchange-placement-results for the six collectors.
use crate::{
    orchestrator::Exchange,
    trading::{OrderError, PreparedOrder, PreparedType},
    Address,
};
use action_wire::user::orders::Builder;
use dex_registry::registry::Pdi;
use node115_assets::{PerpAsset, Px, SpotAsset};

/// Fields read from the 0x278-byte perp or 0x288-byte spot fill.
/// A tag other than one contributes no priority amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlacementFill<A> {
    pub asset: A,
    pub lots: u64,
    pub notional: u64,
    pub priority: [Option<u64>; 2],
    pub second_side: bool,
}

/// Successful output from one placement, before the collector consumes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement<A> {
    pub oid: u64,
    pub client_id: Option<[u8; 16]>,
    pub fills: Vec<PlacementFill<A>>,
    /// Low bit at success result +0x59.
    pub check_resting_priority: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FillSummary {
    pub total_size: f64,
    pub average_price: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlacementReply {
    pub oid: u64,
    pub client_id: Option<[u8; 16]>,
    /// Some for tag 0. Tag 1 carries the IDs alone.
    pub fill: Option<FillSummary>,
}

#[derive(Debug, PartialEq)]
pub struct PlacementBatch<E> {
    pub replies: Vec<Result<PlacementReply, E>>,
    /// Passed to the final priority handler only for a positive bid.
    pub priority_total: u64,
}

/// Shared arguments for grouping Na and P. A zero bid disables the
/// additional order lookup even if the group was explicitly P(0).
pub struct PlacementGroup<'a, A> {
    pub user: Address,
    pub rows: &'a [PreparedOrder<A>],
    pub builder: Option<&'a Builder>,
    pub bid: u32,
}

pub struct PlacementRequest<'a, A> {
    pub index: usize,
    pub user: Address,
    pub order: &'a PreparedOrder<A>,
    pub builder: Option<&'a Builder>,
    pub bid: u32,
}

impl<A> PlacementRequest<'_, A> {
    /// The extra lookup receives this byte from prepared +16 and +25.
    pub fn is_alo(&self) -> bool {
        matches!(self.order.order_type, PreparedType::Limit(0))
    }
}

pub trait PlacementAsset: Copy + Eq {
    /// Use the order's clearinghouse and the actual fill's asset.
    fn summarize(
        self,
        exchange: &Exchange,
        fills: &[PlacementFill<Self>],
    ) -> Result<Option<FillSummary>, OrderError>;
}

// 0x2d3abc0 and 0x2d3aeb0 accumulate in integers and truncate the
// quotient before any conversion to binary64.
fn totals<A: Copy + Eq>(fills: &[PlacementFill<A>]) -> Option<(A, u64, Px)> {
    let first = fills.first()?;
    let mut size = 0_u64;
    let mut notional = 0_u64;
    for fill in fills {
        if fill.asset != first.asset {
            return None;
        }
        size = size.saturating_add(fill.lots);
        notional = notional.saturating_add(fill.notional);
    }
    if size == 0 || size > notional {
        return None;
    }
    Some((first.asset, size, Px(notional / size)))
}

impl PlacementAsset for PerpAsset {
    fn summarize(
        self,
        exchange: &Exchange,
        fills: &[PlacementFill<Self>],
    ) -> Result<Option<FillSummary>, OrderError> {
        let dex = exchange
            .dex_registry
            .get(Pdi(self.pdi().0 as usize))
            .map_err(|_| OrderError::InvalidLayout)?;
        let meta = &dex.clearinghouse.perp_meta;
        let Some((asset, lots, price)) = totals(fills) else {
            return Ok(None);
        };
        Ok(Some(FillSummary {
            total_size: meta.sz_to_f64(asset, lots).map_err(OrderError::Metadata)?,
            average_price: meta.px_to_f64(asset, price).map_err(OrderError::Metadata)?,
        }))
    }
}

// Spot size uses all 256 entries of the table at 0x60d448. Multiplication
// order matters beyond the exactly representable powers of ten.
pub(crate) const SIZE_DIVISORS: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < table.len() {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
};

impl PlacementAsset for SpotAsset {
    fn summarize(
        self,
        exchange: &Exchange,
        fills: &[PlacementFill<Self>],
    ) -> Result<Option<FillSummary>, OrderError> {
        let Some((pair, lots, price)) = totals(fills) else {
            return Ok(None);
        };
        let meta = &exchange.spot_meta;
        let average_price = meta.px_to_f64(pair, price).map_err(OrderError::Metadata)?;
        let decimals = meta
            .pair_base_sz_decimals(pair)
            .map_err(OrderError::Metadata)?;
        Ok(Some(FillSummary {
            total_size: lots as f64 / SIZE_DIVISORS[usize::from(decimals)],
            average_price,
        }))
    }
}

impl Exchange {
    /// 0x2703230 and 0x2703da0. Place rows in order, retaining individual
    /// rejections. The execution and resting-order charge callbacks receive
    /// the live exchange. A metadata fault stops the collector.
    pub fn collect_placements<A: PlacementAsset, E>(
        &mut self,
        group: PlacementGroup<'_, A>,
        execute: impl FnMut(&mut Self, &PlacementRequest<'_, A>) -> Result<Placement<A>, E>,
        mut resting_charge: impl FnMut(&mut Self, &PlacementRequest<'_, A>, u64) -> u64,
    ) -> Result<PlacementBatch<E>, OrderError> {
        self.collect_with_charge(group, execute, |ex, request, oid| {
            Ok(resting_charge(ex, request, oid))
        })
    }

    pub(crate) fn collect_with_charge<A: PlacementAsset, E>(
        &mut self,
        group: PlacementGroup<'_, A>,
        mut execute: impl FnMut(&mut Self, &PlacementRequest<'_, A>) -> Result<Placement<A>, E>,
        mut resting_charge: impl FnMut(
            &mut Self,
            &PlacementRequest<'_, A>,
            u64,
        ) -> Result<u64, OrderError>,
    ) -> Result<PlacementBatch<E>, OrderError> {
        let mut replies = Vec::with_capacity(group.rows.len());
        let mut priority_total = 0_u64;
        for (index, order) in group.rows.iter().enumerate() {
            let request = PlacementRequest {
                index,
                user: group.user,
                order,
                builder: group.builder,
                bid: group.bid,
            };
            let placed = match execute(self, &request) {
                Ok(value) => value,
                Err(error) => {
                    replies.push(Err(error));
                    continue;
                }
            };
            for fill in &placed.fills {
                if let Some(amount) = fill.priority[usize::from(fill.second_side)] {
                    priority_total = priority_total.saturating_add(amount);
                }
            }
            if group.bid != 0 && placed.check_resting_priority {
                let extra = resting_charge(self, &request, placed.oid)?;
                priority_total = priority_total.saturating_add(extra);
            }
            replies.push(Ok(PlacementReply {
                oid: placed.oid,
                client_id: placed.client_id,
                fill: order.asset.summarize(self, &placed.fills)?,
            }));
        }
        Ok(PlacementBatch {
            replies,
            priority_total,
        })
    }
}
