// MIT. Independent model of the node 115 L4 book snapshot rows and their serde encoders (issue 3921).
#![forbid(unsafe_code)]
use primitive_types::H160;
use serde::{Serialize, Serializer};
use std::collections::BTreeMap;

pub mod order {
    use serde::Serialize;

    use serde::{ser::SerializeStruct, Serializer};


    #[derive(Clone, Copy)]
    pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
    impl Serialize for Tif {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            match self {
                Tif::Alo => s.serialize_unit_variant("Tif", 0, "Alo"),
                Tif::Ioc => s.serialize_unit_variant("Tif", 1, "Ioc"),
                Tif::Gtc => s.serialize_unit_variant("Tif", 2, "Gtc"),
                Tif::FrontendMarket => s.serialize_unit_variant("Tif", 3, "FrontendMarket"),
                Tif::LiquidationMarket => s.serialize_unit_variant("Tif", 4, "LiquidationMarket"),
            }
        }
    }
    #[derive(Clone, Default, Serialize)]
    pub struct Timestamp(u64);
#[derive(Clone, Default)]
pub struct Side(bool);
impl Serialize for Side {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(if self.0 { "A" } else { "B" })
    }
}
#[derive(Clone, Default)]
pub struct Price(f64);
impl Serialize for Price {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&l4_pxfmt::px(self.0))
    }
}
#[derive(Clone, Default)]
#[repr(C)]
pub struct Order {
    coin: String,
    trigger_condition: String,
    children: Vec<Order>,
    order_type: String,
    limit_px: Price,
    sz: Price,
    oid: u64,
    timestamp: Timestamp,
    trigger_px: Price,
    orig_sz: Price,
    side: Side,
    is_trigger: bool,
    is_position_tpsl: bool,
    reduce_only: bool,
    cloid: Option<primitive_types::H128>,
    tif: Option<Tif>,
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
        row.serialize_field("children", &self.children)?;
        row.serialize_field("isPositionTpsl", &self.is_position_tpsl)?;
        row.serialize_field("reduceOnly", &self.reduce_only)?;
        row.serialize_field("orderType", &self.order_type)?;
        row.serialize_field("origSz", &self.orig_sz)?;
        row.serialize_field("tif", &self.tif)?;
        row.serialize_field("cloid", &self.cloid)?;
        row.end()
    }
}
    /// Order with its priority rate (encoders 0x23f73d0, 0x23f7170 and 0x23f6ec0).
    #[derive(Clone, Default, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct OrderWithPriority {
        pub db_order: Order,
        pub priority_rate: Option<u32>,
    }
    const _: () = assert!(std::mem::size_of::<Order>() == 168 && std::mem::size_of::<OrderWithPriority>() == 176);
}

/// An order with or without its user. The encoding carries no variant tag.
#[derive(Clone, Serialize)]
#[serde(untagged)]
pub enum Row<O> {
    WithUser((H160, O)),
    Plain(O),
}

/// Bid and ask side.
#[derive(Clone, Serialize)]
pub struct SideMap<T>(pub [T; 2]);

/// Book snapshot: the two sides alone, or with the list of untriggered orders.
#[derive(Clone, Serialize)]
#[serde(untagged)]
pub enum Snapshot<O> {
    Book(SideMap<Vec<Row<O>>>),
    WithUntriggered { book_orders: SideMap<Vec<Row<O>>>, untriggered_orders: Vec<Row<O>> },
}

/// Unrelated records. They give the shared encoder helpers several callers, as in the node.
pub mod others {
    use primitive_types::{H128, H160, H256, H512};
    use serde::{Serialize, Serializer};
    /// A number written through collect_str. It gives the JSON escape writer a second caller.
    #[derive(Clone, Default)]
    pub struct Text(pub u64);
    impl Serialize for Text {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_str(&format_args!("{}-{}", self.0, self.0 ^ 1))
        }
    }
    #[derive(Clone, Default, Serialize)]
    pub struct Pair(pub H160, pub u64);
    #[derive(Clone, Default, Serialize)]
    pub struct Named { pub user: H160, pub name: String, pub rows: Vec<(H160, u64)> }
    #[derive(Clone, Default, Serialize)]
    pub struct Nested { pub first: Named, pub second: Vec<Pair>, pub third: (H160, String), pub fourth: (u64, Named) }
    /// Variant encoders: more callers of the JSON object and array end writers.
    #[derive(Clone, Serialize)]
    pub enum Event { Unit, New(u64), Text(String), Rec { x: u64, y: u64 }, More { a: H160, b: String } }
    #[derive(Clone, Default, Serialize)]
    pub struct Flat { pub alpha: u64, pub beta: String, pub gamma: H160, pub delta: Vec<u64>, pub text: Text }
    #[derive(Clone, Default, Serialize)]
    pub struct Outer { pub flat: Flat, pub list: Vec<Flat>, pub pair: (Flat, H160), pub trio: (u64, u64, String), pub events: Vec<Event>, pub hashes: (H128, H256, H512), pub more: Vec<H256> }
}

pub type Books<O> = BTreeMap<String, Snapshot<O>>;
