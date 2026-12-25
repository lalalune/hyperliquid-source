//! Stand-in for the address sets of the chains.
use std::{collections::BTreeSet, hint::black_box, sync::LazyLock};

pub type Address = [u8; 20];

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Chain {
    A,
    B,
    C,
    Local,
}

static KNOWN: LazyLock<BTreeSet<Address>> = LazyLock::new(validators);
static LOCAL: LazyLock<BTreeSet<Address>> = LazyLock::new(validators);

#[inline(never)]
fn validators() -> BTreeSet<Address> {
    black_box(BTreeSet::new())
}

/// Generic, so that the instance here is shared and later crates reach it through the GOT.
#[inline(never)]
pub fn known_validators<T: Into<u8>>(chain: T) -> &'static BTreeSet<Address> {
    black_box(chain.into());
    black_box(&*KNOWN)
}

impl From<Chain> for u8 {
    fn from(c: Chain) -> u8 {
        c as u8
    }
}

pub fn keep() {
    black_box(known_validators::<Chain>(black_box(Chain::A)));
}

impl Chain {
    pub fn validators(self) -> &'static BTreeSet<Address> {
        match self {
            Chain::Local => &LOCAL,
            c => known_validators(c),
        }
    }
}
