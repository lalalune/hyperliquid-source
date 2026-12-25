//! Action records of different shapes; field names and types are examples.
use serde::Serialize;
use std::collections::BTreeMap;

pub mod deploy {
    use super::*;
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub enum Change {
        Register { name: String, decimals: u8, supply: Option<u64> },
        Rates(Vec<(String, f64)>),
        Freeze { user: String, freeze: bool },
        Pair(u32, u32),
        Off,
    }
    #[derive(Serialize)]
    #[serde(tag = "type", rename_all = "camelCase")]
    pub enum Deploy { Spot(Change), Perp { dex: String, change: Vec<Change> }, Nothing }
    #[derive(Serialize)]
    pub struct Prices { pub px: BTreeMap<String, String>, pub at: u64, pub mark: Vec<BTreeMap<String, String>> }
}

pub mod orders {
    use super::*;
    #[derive(Serialize)]
    pub enum Tif { Alo, Ioc, Gtc }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub enum Kind { Limit { tif: Tif }, Trigger { is_market: bool, trigger_px: String, tpsl: String } }
    #[derive(Serialize)]
    pub struct Order { pub a: u32, pub b: bool, pub p: String, pub s: String, pub r: bool, pub t: Kind, #[serde(skip_serializing_if = "Option::is_none")] pub c: Option<String> }
    #[derive(Serialize)]
    pub struct Batch { pub orders: Vec<Order>, pub grouping: String, pub builder: Option<(String, u64)> }
    #[derive(Serialize)]
    pub struct Cancel { pub cancels: Vec<(u32, u64)>, pub fast: Option<bool> }
    #[derive(Serialize)]
    pub struct Modify { pub oid: u64, pub order: Order }
    #[derive(Serialize)]
    pub struct Twap { pub a: u32, pub b: bool, pub s: String, pub m: i64, pub t: bool }
}

pub mod text {
    use super::*;
    /// A number that is written as text through its `Display`.
    pub struct Text(pub u64);
    
    impl std::fmt::Display for Text {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{}:{}", self.0 >> 32, self.0 as u32)
        }
    }
    
    impl Serialize for Text {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.collect_str(self)
        }
    }
}

pub mod user {
    use super::*;
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Send { pub destination: String, pub amount: String, pub time: u64, pub chain: Option<String> }
    #[derive(Serialize)]
    pub struct Leverage { pub asset: u32, pub cross: bool, pub leverage: i32, pub ratio: f64 }
    #[derive(Serialize)]
    pub struct Vote { pub hash: [u8; 32], pub signers: Vec<[u8; 20]>, pub rate: f32, pub data: Vec<u8> }
    #[derive(Serialize)]
    pub struct Limits { pub small: u8, pub short: u16, pub signed: i8, pub half: i16, pub ch: char, pub map: BTreeMap<u64, String> }
    #[derive(Serialize)]
    pub struct Nothing {}
}
