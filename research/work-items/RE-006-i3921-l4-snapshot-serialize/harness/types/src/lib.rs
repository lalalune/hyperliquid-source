// MIT. Independent model of the node 115 L4 book snapshot rows and their serde encoders (issue 3921).
#![forbid(unsafe_code)]
use primitive_types::H160;
use serde::{Serialize, Serializer};
use std::collections::BTreeMap;

pub mod order {
    use serde::Serialize;

    /// Order record. The names are the key literals of encoders 0x25dd560, 0x25ddab0 and 0x25ddf30;
    /// the field types are stand-ins chosen for the 168-byte size.
    #[derive(Clone, Default, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Order {
        pub coin: String,
        pub side: char,
        pub limit_px: u64,
        pub sz: u64,
        pub oid: u64,
        pub timestamp: u64,
        pub trigger_condition: String,
        pub is_trigger: bool,
        pub trigger_px: u64,
        pub is_position_tpsl: bool,
        pub reduce_only: bool,
        pub order_type: String,
        pub orig_sz: u64,
        pub tif: Option<&'static str>,
        pub cloid: Option<(u64, u64)>,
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
