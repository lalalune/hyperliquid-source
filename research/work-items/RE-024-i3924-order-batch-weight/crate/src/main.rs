use std::hint::black_box;

/// One 80-byte order row of the batch. Only the two fields read here are named.
/// Offsets (+0x18 byte, +0x21 byte) and the compared values (== 0, == 2) are observed
/// in node #115 at 0x41d5c40; the names reduce_only / tif and Alo are inferences.
#[repr(C)]
pub struct Order {
    pub head: [u64; 3],
    pub reduce_only: u8,
    pub mid: [u8; 8],
    pub tif: Tif,
    pub tail: [u8; 46],
}
#[repr(u8)]
#[derive(PartialEq, Eq, Clone, Copy)]
pub enum Tif { Gtc = 0, Ioc = 1, Alo = 2 }

pub struct Batch {
    pub orders: Vec<Order>,
    pub grouped: bool,
}
#[repr(C)]
pub struct Config {
    pub head: [u64; 5],
    pub weight: f64,
}
#[repr(u16)]
/// Error side of the result: a u16-tagged enum. Tag 0x158 carries the order vector
/// reference; Ok(f64) takes the niche tag 0x1a2 = 418, so the error has tags 0..=417.
/// Only the variant built here is named; the others fix the tag range.
pub enum Error<'a> {
    Unknown = 0,
    TooManyOrders(&'a Vec<Order>) = 344,
    Other(String) = 417,
}

#[inline(never)]
pub fn batch_weight<'a>(batch: &'a Batch, cfg: &Config) -> Result<f64, Error<'a>> {
    if batch.orders.len().min(10_001) == 10_001 {
        return Err(Error::TooManyOrders(&batch.orders));
    }
    if batch.grouped {
        return Ok(cfg.weight);
    }
    let free = batch.orders.iter().all(|o| o.tif == Tif::Alo && o.reduce_only == 0);
    Ok(if free { 0.0 } else { cfg.weight })
}

fn main() {
    let b = Batch { orders: Vec::new(), grouped: std::env::args().count() > 2 };
    let c = Config { head: [0; 5], weight: 1.0 };
    let f: for<'a> fn(&'a Batch, &Config) -> Result<f64, Error<'a>> = batch_weight;
    match black_box(f)(&b, &c) { Ok(v) => println!("{v}"), Err(Error::Other(s)) => println!("{s}"), Err(_) => {} }
}
