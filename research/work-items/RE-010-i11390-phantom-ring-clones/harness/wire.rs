//! Vector clone of the 72-byte order row of the wire. Names from RE-008-fam-a-order-decoders. Compiled, never run.
#![allow(dead_code)]
#[path = "../../RE-001-node115-l1map-sampler/jem.rs"] mod jem;
use std::{hint::black_box, marker::PhantomData};
#[derive(Clone, Copy)] pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
#[derive(Clone, Copy)] pub enum Tpsl { Tp, Sl }
#[derive(Clone, Copy)] pub struct H128([u8; 16]);
#[derive(Clone, Copy)] pub struct Cloid(H128);
/// Quantity with a phantom type: its derived clone is not reduced to a plain copy.
#[derive(Clone)] pub struct Quantity<T>(u64, PhantomData<T>);
#[derive(Clone)] pub struct Limit { tif: Tif }
#[derive(Clone)] pub struct Trigger { is_market: bool, trigger_px: Quantity<Tif>, tpsl: Tpsl }
#[derive(Clone)] pub enum OrderType { Limit(Limit), Trigger(Trigger) }
/// `asset` is a stand-in for a tagged word of 16 bytes.
#[derive(Clone)] pub struct OrderWire<P> { is_buy: bool, px: P, sz: P, asset: Option<u64>, reduce_only: bool, kind: OrderType, cloid: Option<Cloid> }
type Row = OrderWire<u64>;
fn main() { black_box(<Vec<Row> as Clone>::clone as fn(&Vec<Row>) -> Vec<Row>); }
