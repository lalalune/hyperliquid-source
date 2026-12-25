//! Ring clone of the rows (order id, untriggered order). Field names from RE-006-node115-order-core-clone. Compiled, never run.
#![allow(dead_code)]
#[path = "../../RE-001-node115-l1map-sampler/jem.rs"] mod jem;
use std::{collections::{BTreeMap, BTreeSet, VecDeque}, hint::black_box, marker::PhantomData, num::NonZeroU64};
#[derive(Clone, Copy)] pub enum Side { A, B }
#[derive(Clone, Copy)] pub enum TpSl { Tp, Sl }
#[derive(Clone, Copy)] pub struct H128([u8; 16]);
#[derive(Clone, Copy)] pub struct Cloid(H128);
#[derive(Clone, Copy)] pub struct User([u8; 20]);
#[derive(Clone, Copy)] pub struct Oid(u64);
#[derive(Clone, Copy)] pub struct TwapId(u64);
#[derive(Clone, Copy)] pub enum Description {
    Limit, Market, TakeProfitMarket, TakeProfitLimit, StopMarket, StopLimit, CloseForVaultWithdrawal, SpotDustConversion,
    BorrowLendLiquidation, TwapSlice(TwapId), TrailingStopMarket,
}
#[derive(Clone)] pub struct Relationships { children: Vec<Oid>, parent: Option<Oid>, sibling: Option<Oid> }
#[derive(Clone, Copy)] pub struct BuilderShare { b: User, s: u64 }
#[derive(Clone)] pub struct Builder { f: u64, s: Vec<BuilderShare>, b: User }
/// Price and size with a phantom market type. With plain newtypes the order tag is compared as 4 bytes, the node uses 8.
#[derive(Clone)] pub struct Px<T>(NonZeroU64, PhantomData<T>);
#[derive(Clone)] pub struct Sz<T>(u64, PhantomData<T>);
macro_rules! orders { ($m:ident $market:ident) => {
    #[derive(Clone)] pub struct $market;
    pub mod $m {
        use super::*;
        type M = super::$market;
        #[derive(Clone)] pub struct Core {
            timestamp: u64, sz: Option<Sz<M>>, reduce_only: bool, relationships: Relationships, description: Description,
            cloid: Option<Cloid>, builder: Option<Builder>, side: Side, limit_px: Px<M>,
        }
        #[derive(Clone)] pub struct TriggerOrder { core: Core, is_market: bool, trigger_px: Px<M>, tpsl: TpSl }
        #[derive(Clone)] pub enum Retrace { Pct(u64), Px(Px<M>) }
        #[derive(Clone)] pub struct TrailingStop { a: Option<Px<M>>, b: Option<Px<M>>, core: Core, retrace: Retrace }
        #[derive(Clone)] pub enum Untriggered { Trigger(TriggerOrder), TrailingStop(TrailingStop) }
    }
}; }
orders!(m0 PerpMarket);
orders!(m1 SpotMarket);
/// Rows without a counterpart in the node: they only fill the codegen units.
#[derive(Clone)] pub enum Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
#[derive(Clone)] pub struct FillA { name: String, x: u64, m: Map<u64, u64>, y: u64, z: u64 }
#[derive(Clone)] pub struct FillB { s: BTreeSet<u64>, q: VecDeque<u64>, n: Map<u64, [u64; 3]> }
macro_rules! rings { ($($t:ty),*) => { $( black_box(<VecDeque<$t> as Clone>::clone as fn(&VecDeque<$t>) -> VecDeque<$t>); )* }; }
fn main() {
    #[cfg(both)]
    rings!((Oid, m0::Untriggered), (Oid, m1::Untriggered), (User, FillA), (User, FillB));
    #[cfg(not(both))]
    rings!((Oid, m0::Untriggered), (User, FillA), (User, FillB));
}
