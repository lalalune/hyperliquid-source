// SPDX-License-Identifier: MIT
//! Clone of `vec::IntoIter<Order>` for the 0x48-byte order of node #115. Compiled for comparison only, never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;

pub mod types {
    use std::marker::PhantomData;

    /// Quantity with a unit marker. The marker keeps the MIR optimizer from folding the derived clone of an enclosing value.
    #[derive(Clone)]
    pub struct Qty<Unit>(pub u64, pub PhantomData<Unit>);
    pub struct PxUnit;
    pub struct SzUnit;
    impl Clone for PxUnit { fn clone(&self) -> Self { PxUnit } }
    impl Clone for SzUnit { fn clone(&self) -> Self { SzUnit } }
    pub type Px = Qty<PxUnit>;
    pub type Sz = Qty<SzUnit>;
    #[derive(Clone, Copy)]
    pub enum Tif { Alo, Ioc, Gtc, FrontendMarket }
    #[derive(Clone, Copy)]
    pub enum Tpsl { Tp, Sl }
    #[derive(Clone, Copy)]
    pub struct Limit { pub tif: Tif }
    #[derive(Clone)]
    pub struct Trigger { pub is_market: bool, pub trigger_px: Px, pub tpsl: Tpsl }
    #[derive(Clone)]
    pub enum OrderType { Limit(Limit), Trigger(Trigger) }

    /// Order of an action (0x48 bytes). It is generic over the asset: for a plain struct rustc folds the clone of the client id
    /// into one copy, the node tests its tag. The side is declared before the pair price and asset.
    #[derive(Clone)]
    pub struct AssetOrder<Asset> {
        pub is_buy: bool,
        pub limit_px: Px,
        pub asset: Asset,
        pub sz: Option<Sz>,
        pub reduce_only: bool,
        pub order_type: OrderType,
        pub cloid: Option<[u8; 16]>,
    }
    pub type Order = AssetOrder<usize>;
    const _: [(); 0x48] = [(); size_of::<Order>()];
    const _: [(); 0] = [(); std::mem::offset_of!(Order, sz)];
    const _: [(); 0x10] = [(); std::mem::offset_of!(Order, order_type)];
    const _: [(); 0x20] = [(); std::mem::offset_of!(Order, limit_px)];
    const _: [(); 0x28] = [(); std::mem::offset_of!(Order, asset)];
    const _: [(); 0x30] = [(); std::mem::offset_of!(Order, is_buy)];
    const _: [(); 0x31] = [(); std::mem::offset_of!(Order, reduce_only)];
    const _: [(); 0x32] = [(); std::mem::offset_of!(Order, cloid)];

}
use types::*;

#[inline(never)]
pub fn clone_orders(x: &std::vec::IntoIter<Order>) -> std::vec::IntoIter<Order> { x.clone() }
/// Two more users of the clones. They are compiled only for the second build, where they change what LLVM inlines.
#[cfg(more_users)]
pub mod users {
    use super::*;
    #[inline(never)]
    pub fn vec_twice(x: &Vec<Order>) -> (Vec<Order>, Vec<Order>) { (x.clone(), x.to_vec()) }
    #[inline(never)]
    pub fn both_ways(x: &std::vec::IntoIter<Order>) -> usize {
        let mut n = 0;
        for o in x.clone() { black_box(&o); n += 1 }
        for o in x.clone().rev() { black_box(&o); n += 1 }
        n
    }
}

pub fn get<T>(x: usize) -> T {
    let mut v: Vec<T> = black_box(Vec::new());
    v.swap_remove(x)
}

fn main() {
    let n = std::env::args().count();
    let x: Vec<Order> = get(n);
    let it = get::<Vec<Order>>(n).into_iter();
    black_box(clone_orders(&it));
    #[cfg(more_users)]
    {
        black_box(users::vec_twice(&x));
        black_box(users::both_ways(&it));
    }
    black_box(x);
}
