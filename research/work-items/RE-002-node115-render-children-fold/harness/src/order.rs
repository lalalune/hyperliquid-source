//! Order of an action, in the field order of the wire (a, b, p, s, r, t, c).
use std::marker::PhantomData;

/// Quantity with a unit marker. The marker keeps the MIR optimizer from folding the derived clone of an enclosing value.
#[derive(Clone)]
pub struct Qty<Unit>(pub u64, pub PhantomData<Unit>);
pub struct PxUnit;
pub struct SzUnit;
impl Clone for PxUnit {
    fn clone(&self) -> Self { PxUnit }
}
impl Clone for SzUnit {
    fn clone(&self) -> Self { SzUnit }
}
pub type Px = Qty<PxUnit>;
pub type Sz = Qty<SzUnit>;

#[derive(Clone, Copy)]
pub enum Side { Bid, Ask }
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

#[derive(Clone)]
pub struct Order<Asset> {
    pub limit_px: Px,
    pub asset: Asset,
    pub side: Side,
    pub sz: Option<Sz>,
    pub reduce_only: bool,
    pub order_type: OrderType,
    pub cloid: Option<[u8; 16]>,
}
const _: [(); 0x48] = [(); std::mem::size_of::<Order<usize>>()];
const _: [(); 0] = [(); std::mem::offset_of!(Order<usize>, sz)];
const _: [(); 0x10] = [(); std::mem::offset_of!(Order<usize>, order_type)];
const _: [(); 0x20] = [(); std::mem::offset_of!(Order<usize>, limit_px)];
const _: [(); 0x28] = [(); std::mem::offset_of!(Order<usize>, asset)];
const _: [(); 0x30] = [(); std::mem::offset_of!(Order<usize>, side)];
const _: [(); 0x31] = [(); std::mem::offset_of!(Order<usize>, reduce_only)];
const _: [(); 0x32] = [(); std::mem::offset_of!(Order<usize>, cloid)];
