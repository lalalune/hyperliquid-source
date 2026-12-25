//! Layout stand-ins. Names are descriptive.
use std::sync::Arc;

/// 72 bytes, 46 variants; the tag value 46 is free and marks `Ok`.
#[allow(dead_code)]
#[repr(align(8))]
pub enum Error {
    Detail([u8; 7], [u64; 8]),
    E1,
    E2,
    E3,
    E4,
    E5,
    E6,
    E7,
    E8,
    E9,
    E10,
    E11,
    E12,
    E13,
    E14,
    E15,
    E16,
    E17,
    E18,
    E19,
    E20,
    Empty,
    E22,
    E23,
    E24,
    E25,
    E26,
    E27,
    E28,
    E29,
    E30,
    E31,
    E32,
    E33,
    E34,
    E35,
    E36,
    E37,
    E38,
    E39,
    E40,
    E41,
    E42,
    E43,
    E44,
    E45,
}

#[derive(PartialEq, Clone, Copy)]
#[repr(transparent)]
pub struct Kind(pub u64);

#[repr(C)]
pub struct Block {
    head: [u64; 3],
    kind: Kind,
    a: [u64; 6],
    short_round: u64,
    b: [u64; 9],
    long_round: u64,
    tail: [u64; 86],
}

impl Block {
    pub fn round(&self) -> &u64 {
        if self.kind == Kind(0x8000_0000_0000_0001) { &self.short_round } else { &self.long_round }
    }
}

pub type Attachments = Vec<(u64, u64, u64, u64, Arc<Vec<u8>>)>;

/// A signed block as it arrives.
pub struct Signed {
    pub block: Arc<Block>,
    pub attachments: Arc<Attachments>,
}

/// The same two owners after the checks. In the node both types release the same two kinds of `Arc`. The second list type
/// here only stops the compiler from merging the release code of `Signed` and `Verified`, of which the node has two copies.
pub struct Verified {
    pub block: Arc<Block>,
    pub attachments: Arc<CheckedAttachments>,
}

pub struct CheckedAttachments {
    pub list: Attachments,
    pub count: u64,
}

pub struct Keys(#[allow(dead_code)] [u64; 8]);

pub struct Context<'a> {
    pub round: u64,
    pub parent: Option<[u8; 32]>,
    pub last: bool,
    pub keys: &'a Keys,
}

/// A user of the list type in the crate of the type.
#[inline(never)]
pub fn append(list: &mut Vec<Verified>, item: Verified) {
    list.push(item)
}
