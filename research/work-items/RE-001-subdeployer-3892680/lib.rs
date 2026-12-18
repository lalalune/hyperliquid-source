#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
#[cfg(dex)]
use std::collections::BTreeSet;
use std::collections::{BTreeMap, VecDeque};
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct User([u8; 20]);
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Star {
    ModifyApproval,
    ModifyBackstopLiquidatorApproval,
    SetReduceOnly,
    Cancel,
    CancelAll,
    Order,
    SendAsset,
    #[cfg(not(short))]
    SetOracle,
}
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Deploy {
    RegisterAsset,
    SetOracle,
    InsertMarginTable,
    SetFeeRecipient,
    HaltTrading,
    SetMarginTableIds,
    SetOpenInterestCaps,
    SetFundingMultipliers,
    SetMarginModes,
    SetDeployerFees,
    SetFundingInterestRates,
    DisableDex,
    SetPerpAnnotation,
    MigrateDexQuoteToken,
    SetFundingClamps,
    Hip3Star(Star),
}
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Choice {
    A,
    B,
    C,
}
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key {
    Short(bool),
    Long(u64, Choice),
}
pub enum Map {
    Small(VecDeque<(User, [u64; 3])>),
    Large(BTreeMap<User, [u64; 3]>),
}
pub struct Data(pub Map, pub [u64; 3]);
#[cfg(dex)]
type Row = (Deploy, BTreeSet<User>);
#[cfg(dex)]
type Tree = BTreeSet<User>;
#[cfg(long)]
type Row = (Key, Data);
#[cfg(long)]
type Tree = BTreeMap<User, [u64; 3]>;
#[inline(never)]
#[unsafe(no_mangle)]
pub fn anchor() {
    std::hint::black_box(
        BTreeMap::from_iter::<<VecDeque<Row> as IntoIterator>::IntoIter> as *const (),
    );
    #[cfg(dex)]
    std::hint::black_box(drain as *const ());
    #[cfg(long)]
    {
        type Iter = <Tree as IntoIterator>::IntoIter;
        std::hint::black_box(Iter::next as *const ());
        std::hint::black_box(Iter::next_back as *const ());
    }
    std::hint::black_box(std::ptr::drop_in_place::<Tree> as *const ());
}
#[inline(never)]
#[cfg(dex)]
pub fn drain(tree: Tree, each: fn(<Tree as IntoIterator>::Item)) {
    for entry in tree {
        each(entry)
    }
}
