//! Vote tracker entry (#115 0x2cc00c0): floor test, vote count, prune after a decision.
use base::*;
use std::panic::Location;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
pub struct Item {
    pub hash: [u8; 32],
    pub parent: u64,
    pub set: u64,
}
pub struct Decided {
    pub stake: L1Map<Address, Signature>,
    pub keys: L1Map<Address, Signature>,
    pub item: Item,
}
pub struct Stakes(pub u64);
pub struct Keys(pub u64);
pub type Who = (Option<Address>, Option<Address>);
#[repr(C)]
pub struct Vote<'a> {
    pub keep_from: Option<u64>,
    pub stakes: &'a Stakes,
    pub keys: &'a Keys,
    pub round: u64,
    pub item: Item,
    pub signature: Signature,
    pub who: Who,
}
#[repr(C)]
pub struct Rounds {
    pub name: String,
    pub rows: L1Map<u64, [u64; 11]>,
    pub fraction: f64,
    pub limit: f64,
}
#[repr(C)]
pub struct Tracker {
    pub floor: Option<u64>,
    pub rounds: Rounds,
}

unsafe extern "Rust" {
    fn add_impl(
        r: &mut Rounds,
        round: u64,
        item: Item,
        who: &Who,
        signature: Signature,
        a: &Stakes,
        b: &Keys,
    ) -> Option<Decided>;
    fn prune_impl(r: &mut Rounds, below: u64, b: &Keys, part: (u64, u64), at: &'static Location<'static>) -> Vec<u64>;
}
impl Rounds {
    #[inline(never)]
    fn add(
        &mut self,
        round: u64,
        item: Item,
        who: &Who,
        signature: Signature,
        a: &Stakes,
        b: &Keys,
    ) -> Option<Decided> {
        self.fraction += 1.0;
        let who = *who;
        unsafe { add_impl(self, round, item, &who, signature, a, b) }
    }
    #[inline(never)]
    #[track_caller]
    pub fn prune(&mut self, below: u64, b: &Keys, part: (u64, u64)) -> Vec<u64> {
        self.fraction += 2.0;
        unsafe { prune_impl(self, below, b, part, Location::caller()) }
    }
}
impl Tracker {
    #[inline(never)]
    #[track_caller]
    pub fn add(&mut self, vote: Vote<'_>) -> Option<Decided> {
        let Vote {
            round,
            who,
            keep_from,
            keys,
            stakes,
            ..
        } = vote;
        if let Some(floor) = self.floor
            && round < floor
        {
            touch();
            return None;
        }
        let decided = self.rounds.add(round, vote.item, &who, vote.signature, stakes, keys);
        if decided.is_some()
            && let Some(below) = keep_from
        {
            self.rounds.prune(below, keys, (1, 3));
            self.floor = self.floor.max(Some(below));
        }
        decided
    }
}
/// The lazily read build mode text (#115 0x64f01c0, filled by 0x1568de0).
pub static BUILD_MODE: LazyLock<String> = LazyLock::new(String::new);
/// The log line of a late vote is compiled out in the node; reading the build mode is what remains of it.
pub fn touch() {
    LazyLock::force(&BUILD_MODE);
}
#[inline(never)]
pub fn show() -> usize {
    BUILD_MODE.len()
}
