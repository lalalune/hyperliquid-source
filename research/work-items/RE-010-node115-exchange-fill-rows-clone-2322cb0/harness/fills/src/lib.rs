//! Rows of fills with the orders of both participants. Sizes, offsets and the order of the fields come from the node; names are ours.
#![forbid(unsafe_code)]
use std::marker::PhantomData;

#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
/// Marker of a unit; a derived clone of a generic type keeps the test of an optional value.
pub struct Unit;
impl Clone for Unit { fn clone(&self) -> Self { Unit } }
#[derive(Clone)]
pub struct Bytes<T>(pub [u8; 16], pub PhantomData<T>);
#[derive(Clone)]
pub struct Qty<T>(pub u64, pub PhantomData<T>);
#[derive(Clone)]
pub struct Pair<T>(pub [u64; 2], pub PhantomData<T>);
type Num = Qty<Unit>;

/// 32-byte row that is copied as a block.
#[derive(Clone, Copy)]
pub struct Leg(pub [u64; 4]);
#[derive(Clone)]
pub struct Route { pub user: User, pub word: u64, pub legs: Vec<Leg> }
#[derive(Clone)]
pub struct Return { pub user: User, pub legs: Vec<Leg>, pub word: u64 }
#[derive(Clone)]
pub struct Fee { pub user: User, pub rate: Num }
#[derive(Clone)]
pub struct Terms<R> { pub fee: Option<Fee>, pub a: u64, pub b: u64, pub back: R }
#[derive(Clone)]
pub struct Context<T> { pub terms: T, pub c: u64, pub d: u64, pub e: u64 }

/// 288 bytes with one optional number first, 296 bytes with an optional pair.
#[derive(Clone)]
pub struct Order<P> {
    pub user: User,
    pub first: P,
    pub size: u64,
    pub second: Option<Num>,
    pub cloid: Option<Bytes<Unit>>,
    pub route: Option<Route>,
    pub context: Option<Context<Terms<Option<Return>>>>,
    pub third: Option<Num>,
}
pub type Single = Order<Option<Num>>;
pub type Double = Order<Option<Pair<Unit>>>;

#[derive(Clone, Copy)]
pub enum Dir { Bid, Ask }
/// 12 bytes that are copied as one value.
#[derive(Clone, Copy)]
pub struct Time(pub std::num::NonZeroI32, pub u32, pub u32);

/// 648-byte row.
pub struct Trade {
    pub coin: u64,
    pub dir: Dir,
    pub px: u64,
    pub sz: u64,
    pub ntl: u64,
    pub parties: [Double; 2],
    pub id: u64,
    pub time: Time,
}
/// Written out: a derived clone is an inline function, which would be compiled into the crate of the caller.
impl Clone for Trade {
    fn clone(&self) -> Self {
        Trade {
            coin: self.coin,
            dir: self.dir,
            px: self.px,
            sz: self.sz,
            ntl: self.ntl,
            parties: self.parties.clone(),
            id: self.id,
            time: self.time,
        }
    }
}

mod weight;
