// MIT. Independent model of the node 115 L4 book snapshot rows and their serde encoders (issue 3921).
#![forbid(unsafe_code)]
#[cfg(not(layout_only))]
type H160 = [u8; 20];
use serde::Serialize;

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
    const _: () = assert!(
        std::mem::size_of::<Order>() == 168 && std::mem::size_of::<OrderWithPriority>() == 176
    );
}

#[cfg(not(layout_only))]
/// An order with or without its user. The encoding carries no variant tag.
#[derive(Clone, Serialize)]
#[serde(untagged)]
pub enum Row<O> {
    WithUser((H160, O)),
    Plain(O),
}

#[cfg(not(layout_only))]
/// Bid and ask side.
#[derive(Clone, Serialize)]
pub struct SideMap<T>(pub [T; 2]);

#[cfg(not(layout_only))]
/// Book snapshot: the two sides alone, or with the list of untriggered orders.
#[derive(Clone, Serialize)]
#[serde(untagged)]
pub enum Snapshot<O> {
    Book(SideMap<Vec<Row<O>>>),
    WithUntriggered {
        book_orders: SideMap<Vec<Row<O>>>,
        untriggered_orders: Vec<Row<O>>,
    },
}

// A layout control. Keep the row stride and the distinct Order types but
// summarize only a count. This deliberately does not serialize the book.
#[cfg(layout_only)]
pub struct Snapshot<O>(pub [Vec<O>; 3]);

#[cfg(layout_only)]
impl<O> Serialize for Snapshot<O> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0[0].len() as u64)
    }
}
