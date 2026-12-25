//! Layout projections of the two-half fill row and the two callees in another crate (0x3c06980, 0x3d19aa0).
//! All names are ours. The halves are the stand-ins of RE-002-node115-p07-half-row-map-fold. MIT.
#![crate_type = "rlib"]
use std::hint::black_box;
use std::num::NonZeroU64;

type Hash = [u8; 32];
#[derive(Clone)]
pub enum Kind<const N: usize> { A([u64; N]), B([u64; N]) }
#[derive(Clone)]
pub struct Leg { pub kind: Kind<4>, pub links: Option<Vec<Hash>> }
/// One participant of a fill, 0x128 bytes.
#[derive(Clone)]
pub struct Half { pub links: Option<Vec<Hash>>, pub leg: Option<Leg>, pub mark: Option<Kind<8>>, pub kind: Kind<6>, pub rest: [u64; 10] }

/// A fill on one spot book: halves, then index +0x250, price +0x258, 0x288 bytes.
pub struct Row { pub id: [u32; 3], pub halves: [Half; 2], pub index: u64, pub price: u64, pub size: (u64, u64), pub zero: u64, pub flag: bool }
impl Clone for Row {
    #[inline]
    fn clone(&self) -> Row {
        Row { flag: self.flag, index: self.index, price: self.price, size: self.size, halves: self.halves.clone(), zero: self.zero, id: self.id }
    }
}
/// The routed fill on the paired book. Same fields as `Row`, but price +0x250, index +0x258.
pub struct Paired { pub id: [u32; 3], pub flag: bool, pub halves: [Half; 2], pub price: u64, pub index: u64, pub size: (u64, u64), pub zero: u64 }

pub struct Meta([u64; 9]);
pub struct Classes([u64; 9]);
/// Only the two parts passed on are known: +0x90 and +0xd8.
pub struct Context { _head: [u64; 18], pub meta: Meta, pub classes: Classes }

/// Stands for 0x3c06980, which returns the paired book's index and price.
#[inline(never)]
pub fn opposite(classes: &Classes, index: usize, price: NonZeroU64, meta: &Meta) -> Result<(usize, NonZeroU64), u8> {
    black_box((classes, meta));
    if black_box(false) { return Err(3); }
    Ok((index, price))
}
/// Stands for 0x3d19aa0 (matched in RE-004-spot-route-115): tag 3 is `Err`, tag 2 is `Ok(None)`.
#[inline(never)]
pub fn route(meta: &Meta, row: Row, balance: Option<&mut [u64; 2]>) -> Result<Option<Paired>, u8> {
    black_box((meta, &row, &balance));
    if black_box(false) { return Err(9); }
    Ok(black_box(None))
}
