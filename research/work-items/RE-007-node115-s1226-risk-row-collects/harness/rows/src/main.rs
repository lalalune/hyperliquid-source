//! Rows of 0x278 bytes that hold a pair of orders: the copy of a list (0x2321a30).
//! Sizes, offsets and the order of the fields come from the node; names are descriptive.
#![allow(dead_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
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

#[derive(Clone)]
pub struct Row { pub a: u64, pub u: bool, pub b: u64, pub q: (u64, u64), pub h: [Single; 2], pub r: u64, pub s: [u32; 3] }
const _: () = assert!(std::mem::size_of::<Row>() == 0x278 && std::mem::size_of::<Single>() == 0x120);

#[inline(never)]
pub fn singles(x: &[Single; 2]) -> [Single; 2] { x.clone() }
#[inline(never)]
pub fn doubles(x: &[Double; 2]) -> [Double; 2] { x.clone() }
#[inline(never)]
pub fn swapped(v: &[Row]) -> Vec<Row> { v.iter().map(|x| Row { a: x.b, u: x.u, b: x.a, q: x.q, h: x.h.clone(), r: x.r, s: x.s }).collect() }
#[inline(never)]
pub fn tagged_copy(v: &[Row]) -> (u8, Vec<Row>) { (1, v.to_vec()) }
/// 0x2321a30 is the `Clone` of this list.
#[inline(never)]
pub fn copy(v: &Vec<Row>) -> Vec<Row> { v.clone() }
#[derive(Clone)]
pub struct Side { pub h: [Double; 2], pub r: u64 }
#[inline(never)]
pub fn sides(v: &Vec<Side>) -> Vec<Side> { v.clone() }
fn main() {
    let vb: Vec<Row> = Vec::new(); let b = black_box(&vb);
    black_box(swapped(b));
    black_box(tagged_copy(b));
    black_box(copy(b));
    black_box((singles as fn(_) -> _, doubles as fn(_) -> _));
    black_box((sides as fn(_) -> _,));
}
