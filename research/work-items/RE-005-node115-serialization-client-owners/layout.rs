//! Layout probe for #115. Opaque fields are measured in qwords.
//! The map payloads model destruction and are not a wire schema.
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

type Address = [u8; 20];
type Vote = ([u64; 8], u8);

pub enum Votes {
    Small(VecDeque<(Address, Vote)>),
    Large(BTreeMap<Address, Vote>),
}

#[repr(C)]
pub struct Certificate(Votes, [u64; 13], Votes, [u64; 14]);

#[repr(C)]
pub struct Header(Vec<[u8; 32]>, Certificate);

#[repr(C)]
pub struct Signature([u64; 8], u8);

#[repr(C)]
pub struct Signed(Header, Signature);

#[repr(C)]
pub struct Proof(Signed, Votes, [u64; 9]);

#[repr(C)]
pub struct Block(Signed, Option<Proof>);

const _: () = {
    assert!(std::mem::size_of::<Header>() == 304);
    assert!(std::mem::size_of::<Signed>() == 376);
    assert!(std::mem::size_of::<Block>() == 856);
    assert!(std::mem::align_of::<Block>() == 8);
};

// Share the Arc specialization across crate boundaries.
pub fn release(owner: Arc<Block>) {
    drop(owner)
}
