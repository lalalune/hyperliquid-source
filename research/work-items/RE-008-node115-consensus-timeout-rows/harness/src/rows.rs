//! Timeouts of a round and the rounds of the blocks that rows refer to.
use base::l1_map::L1Map;
use std::collections::BTreeSet;

pub type Address = [u8; 20];
pub type Hash = [u8; 32];
pub type Vote = [u64; 9];

/// Signed timeout of one validator: 224 bytes, the signer is at +0x80.
#[repr(C)]
pub struct Timeout {
    signers: L1Map<Address, Vote>,
    body: [u64; 12],
    user: Address,
    tail: [u32; 19],
}

/// 0x2351d60 with its search 0x294bd80: the timeouts of the validators in a set.
#[inline(never)]
pub fn of_members(timeouts: L1Map<Address, Timeout>, members: &BTreeSet<Address>) -> Vec<Timeout> {
    timeouts.into_iter().map(|(_, timeout)| timeout).filter(|timeout| members.contains(&timeout.user)).collect()
}

#[inline(never)]
pub fn u_votes(v: L1Map<Address, Vote>) {
    for x in v { std::hint::black_box(x); }
}
#[inline(never)]
pub fn u_rows(v: L1Map<Address, Timeout>) {
    for x in v { std::hint::black_box(x); }
}

/// Certificate of a round: 144 bytes, the round is at +0x30.
#[repr(C)]
pub struct Cert {
    signers: L1Map<Address, Vote>,
    head: [u64; 2],
    round: u64,
    tail: [u64; 11],
}

pub enum Justify {
    One(Cert),
    Two(Cert, Option<Cert>),
}

impl Justify {
    fn last(&self) -> &Cert {
        match self {
            Self::One(cert) => cert,
            Self::Two(first, None) => first,
            Self::Two(_, Some(second)) => second,
        }
    }
}

/// Block: 376 bytes.
#[repr(C)]
pub struct Block {
    txs: Vec<Hash>,
    justify: Justify,
    tail: [u64; 8],
}

/// Row of 432 bytes that carries its block or only the hash of it.
#[repr(C)]
pub struct Row {
    head: [u64; 3],
    block: Option<Block>,
    hash: Hash,
}

fn rounds<'a>(rows: &'a [Row], blocks: &'a L1Map<Hash, Block>) -> impl Iterator<Item = u64> + 'a {
    rows.iter()
        .filter_map(|row| row.block.as_ref().or_else(|| blocks.get(&row.hash)))
        .map(|block| block.justify.last().round)
}

/// 0x294acb0 is the fold: lowest round that the known blocks of the rows certify.
#[inline(never)]
pub fn lowest_round(rows: &[Row], blocks: &L1Map<Hash, Block>) -> Option<u64> {
    rounds(rows, blocks).min()
}

#[inline(never)]
pub fn lowest_round_below(rows: &[Row], blocks: &L1Map<Hash, Block>, round: u64) -> u64 {
    rounds(rows, blocks).fold(round, u64::min)
}
