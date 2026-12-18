#![forbid(unsafe_code)]
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::{collections::BTreeSet, hint::black_box};
mod bulk;
mod unk;

// The record types are projections to exercise fields. Neither record models the full wire format.
#[cfg(control)]
const CHILD: &str = "childrex";
#[cfg(control)]
const HALTED: &str = "halted_assetx";
#[cfg(actual)]
const CHILD: &str = "children";
#[cfg(actual)]
const HALTED: &str = "halted_assets";

#[derive(Default)]
pub struct Side(bool);
impl Serialize for Side {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(if self.0 { "A" } else { "B" })
    }
}
#[derive(Default)]
pub struct Price(f64);
impl Serialize for Price {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0.to_string())
    }
}
#[derive(Default)]
#[repr(C)]
pub struct Order {
    coin: String,
    trigger_condition: String,
    children: Vec<Order>,
    order_type: String,
    limit_px: Price,
    sz: Price,
    oid: u64,
    timestamp: u64,
    trigger_px: Price,
    orig_sz: Price,
    side: Side,
    is_trigger: bool,
    is_position_tpsl: bool,
    reduce_only: bool,
    cloid: Option<[u8; 16]>,
    tif: Option<u8>,
}
impl Serialize for Order {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut row = s.serialize_struct("Order", 16)?;
        row.serialize_field("coin", &self.coin)?;
        row.serialize_field("side", &self.side)?;
        row.serialize_field("limitPx", &self.limit_px)?;
        row.serialize_field("sz", &self.sz)?;
        row.serialize_field("oid", &self.oid)?;
        row.serialize_field("timestamp", &self.timestamp)?;
        row.serialize_field("triggerCondition", &self.trigger_condition)?;
        row.serialize_field("isTrigger", &self.is_trigger)?;
        row.serialize_field("triggerPx", &self.trigger_px)?;
        row.serialize_field(CHILD, &self.children)?;
        row.serialize_field("isPositionTpsl", &self.is_position_tpsl)?;
        row.serialize_field("reduceOnly", &self.reduce_only)?;
        row.serialize_field("orderType", &self.order_type)?;
        row.serialize_field("origSz", &self.orig_sz)?;
        row.serialize_field("tif", &self.tif)?;
        row.serialize_field("cloid", &self.cloid)?;
        row.end()
    }
}
#[repr(C)]
pub struct Risk {
    prior: [u64; 149],
    total_net_deposit: i64,
    total_non_bridge_deposit: u64,
    adl_shortfall_remaining: u64,
    bridge2_withdraw_fee: u64,
    halted_assets: BTreeSet<u64>,
    rest: [u64; 5],
    perform_auto_deleveraging: u32,
}
impl Serialize for Risk {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut row = s.serialize_struct("Risk", 6)?;
        row.serialize_field("total_net_deposit", &self.total_net_deposit)?;
        row.serialize_field("total_non_bridge_deposit", &self.total_non_bridge_deposit)?;
        row.serialize_field("perform_auto_deleveraging", &self.perform_auto_deleveraging)?;
        row.serialize_field("adl_shortfall_remaining", &self.adl_shortfall_remaining)?;
        row.serialize_field("bridge2_withdraw_fee", &self.bridge2_withdraw_fee)?;
        row.serialize_field(HALTED, &self.halted_assets)?;
        row.end()
    }
}
const _: () = {
    assert!(std::mem::size_of::<Order>() == 168);
    assert!(std::mem::offset_of!(Order, children) == 48);
    assert!(std::mem::offset_of!(Risk, halted_assets) == 1224);
};

pub fn exercise(_words: [u64; 7]) {
    bulk::run_all();
    let child = Order::default();
    let risk = Risk {
        prior: [0; 149],
        total_net_deposit: 0,
        total_non_bridge_deposit: 0,
        adl_shortfall_remaining: 0,
        bridge2_withdraw_fee: 0,
        perform_auto_deleveraging: 0,
        rest: [0; 5],
        halted_assets: BTreeSet::new(),
    };
    let _ = black_box(rmp_serde::to_vec(black_box(&child)));
    let _ = black_box(rmp_serde::to_vec_named(black_box(&child)));
    let _ = black_box(rmp_serde::to_vec(black_box(&risk)));
    let _ = black_box(rmp_serde::to_vec_named(black_box(&risk)));

    let _ = black_box(rmp_serde::to_vec(black_box(&unk::UnknownLen(
        std::slice::from_ref(&child),
    ))));
    let _ = black_box(rmp_serde::to_vec(black_box(&unk::UnknownLen(
        std::slice::from_ref(&child.children),
    ))));
    let _ = black_box(rmp_serde::to_vec(black_box(&unk::UnknownLen(
        std::slice::from_ref(&risk.halted_assets),
    ))));
    let _ = black_box(rmp_serde::to_vec(black_box(&risk.halted_assets)));
    // Contexts keep rustc from folding the two field calls into every record writer.
    macro_rules! probes {
        ($($n:literal),*)=>{$({
            #[derive(Default, Serialize)]
            struct Projection {
                sample: [u64; $n],
                #[cfg_attr(control, serde(rename = "childrex"))]
                children: Vec<Order>,
                #[cfg_attr(control, serde(rename = "halted_assetx"))]
                halted_assets: BTreeSet<u64>,
            }
            let row=Projection::default();
            let _=black_box(rmp_serde::to_vec_named(black_box(&row)));
            let _=black_box(rmp_serde::to_vec(black_box(&row)));
        })*}
    }
    probes!(1, 2, 3, 4, 5, 6, 7, 8, 9);
}
