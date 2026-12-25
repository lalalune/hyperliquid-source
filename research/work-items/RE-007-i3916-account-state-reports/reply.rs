//! Data-only boundary for the repository's existing reply writers.
//! The two formatter modules are compiled unmodified as Rust 2015 modules.
pub mod account_response {
    use grouped::Grouped;

    pub struct Response {
        pub positions: Positions,
        pub values: [f64; 10],
        pub milliseconds: u64,
    }
    pub struct Positions {
        pub rows: Vec<Grouped>,
    }
}

pub mod grouped {
    pub struct Grouped {
        pub response: Response,
        pub candidate: Option<f64>,
    }
    pub struct Response {
        pub numbers: Numbers,
        pub asset: Asset,
        pub range: u8,
    }
    pub struct Asset {
        pub name: Vec<u8>,
    }
    pub struct Numbers {
        pub values: [f64; 9],
        pub entry_price: Option<f64>,
        pub tag: u8,
        pub divisor: u32,
    }
}

extern crate self as clearinghouse_json;
#[path = "clearinghouse_json.rs"]
mod fields;
pub use fields::{amount, write_body};
pub mod position_json;
