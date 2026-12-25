//! Copy of a stored trigger order out of the order map. Types have the layout read from the node.
#![allow(dead_code)]
use core::num::NonZeroU64;
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side { Bid, Ask }

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Tpsl { Tp, Sl }

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OrderDescription {
    Limit, Market, TakeProfitMarket, TakeProfitLimit, StopMarket, StopLimit,
    CloseForVaultWithdrawal, SpotDustConversion, BoleLiquidation,
    TwapSlice(u64), TrailingStopMarket,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Oid(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Head { A(u64), B(&'static u64) }

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Px(pub NonZeroU64);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SubBuilder { pub builder: User, pub share: u64 }
#[derive(Debug, PartialEq, Eq)]
pub struct OrderBuilderInfo { pub fee_rate: u64, pub sub_builders: Vec<SubBuilder>, pub builder: User }
#[derive(Debug, PartialEq, Eq, Default)]
pub struct Relationships { pub children: Vec<Oid>, pub parent: Option<Oid>, pub sibling: Option<Oid> }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trigger {
    pub is_market: bool,
    pub trigger_px: Px,
    pub tpsl: Tpsl,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderCore {
    pub timestamp: Time,
    pub head: Head,
    pub reduce_only: bool,
    pub relationships: Relationships,
    pub description: OrderDescription,
    pub cloid: Option<[u8; 16]>,
    pub builder: Option<OrderBuilderInfo>,
    pub side: Side,
    pub limit_px: Px,
}

fn copy_rows<T: Copy>(v: &Vec<T>) -> Vec<T> {
    let mut out = Vec::with_capacity(v.len());
    out.extend_from_slice(v);
    out
}

impl Clone for Relationships {
    fn clone(&self) -> Self {
        Self { children: copy_rows(&self.children), parent: self.parent, sibling: self.sibling }
    }
}

impl Clone for OrderBuilderInfo {
    fn clone(&self) -> Self {
        Self { fee_rate: self.fee_rate, sub_builders: copy_rows(&self.sub_builders), builder: self.builder }
    }
}

/// A stored order: only the third kind has a trigger.
pub enum Stored {
    First([u64; 25]),
    Second([u64; 25]),
    Trigger(TriggerOrder),
}

#[repr(C)]
pub struct TriggerOrder {
    pub core: OrderCore,
    pub trigger: Trigger,
}

#[repr(C)]
pub struct Row {
    pub oid: Oid,
    pub core: OrderCore,
    pub trigger_px: Px,
    pub is_market: bool,
    pub tpsl: Tpsl,
}

/// The row of one order, or none when it is not a trigger order.
#[inline(never)]
pub fn trigger_row(_: &mut (), oid: &Oid, order: &Stored) -> Option<Row> {
    match order {
        Stored::Trigger(TriggerOrder { core, trigger }) => Some(Row {
            oid: *oid,
            core: core.clone(),
            is_market: trigger.is_market,
            trigger_px: trigger.trigger_px,
            tpsl: trigger.tpsl,
        }),
        _ => None,
    }
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Stored>() == 0xd0);
    assert!(size_of::<Option<Row>>() == 0xd0);
    assert!(offset_of!(Row, core) == 8 && offset_of!(TriggerOrder, trigger) == 0xb8);
};
