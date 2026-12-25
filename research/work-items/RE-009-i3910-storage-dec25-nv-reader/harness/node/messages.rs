//! Layout stand-in for the item of the block channel.
use codec::{Decode, DecodeError};
use std::{hint::black_box, sync::Arc};
pub struct A(Box<dyn Fn() + Send + Sync>);
pub struct B(Vec<u64>);
pub struct C(Box<dyn Fn() + Send + Sync>, u64, u64);
#[derive(Clone)]
pub enum Event { Block(Arc<A>, Option<Arc<B>>), Tx(Arc<C>) }
impl Decode for Event {
    #[inline(never)]
    fn decode(bytes: &[u8], limit: u64) -> Result<Self, DecodeError> {
        match black_box((bytes, limit)).0 {
            [] => Err(DecodeError::V14(limit)),
            [0, ..] => Err(DecodeError::V17(String::from("x"))),
            [1, ..] => Ok(Self::Tx(Arc::new(C(black_box(Box::new(|| ())), 1, 2)))),
            _ => Ok(Self::Block(Arc::new(A(black_box(Box::new(|| ())))), black_box(None::<Arc<B>>))),
        }
    }
}
