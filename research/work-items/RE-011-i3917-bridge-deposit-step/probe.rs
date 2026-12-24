//! Native layout of the node #115 deposit vote step at 0x44d6400.
//! The gate order follows bridge::deposit_votes::native. The two tracker
//! calls stay external. The map lookup is compiled here and compared.
use bridge::small_map::SmallMap;

pub const AMOUNT_LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Event {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EventKey {
    pub block_number: u64,
    pub t: u64,
    pub event: Event,
    pub log_index: u64,
    pub tx_hash: [u8; 32],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Report {
    pub user: [u8; 20],
    pub usd: u64,
}
/// One flat 40-byte row value. A nested report would pad it to 48.
#[derive(Clone, Copy)]
pub struct Finished {
    pub user: [u8; 20],
    pub usd: u64,
    pub time: [u32; 3],
}
#[repr(C)]
pub struct Action {
    pub usd: u64,
    pub event: EventKey,
    pub user: [u8; 20],
}
#[repr(C)]
pub struct Tracker(pub [u64; 41]);
#[repr(C)]
pub struct Owner {
    pub head: [u64; 3],
    pub votes: Tracker,
    pub finished: SmallMap<EventKey, Finished>,
    pub tail: [u64; 10],
    pub last_pruned: u64,
}
pub struct Voter(pub [u8; 33]);
pub struct Sets(pub [u64; 12]);
pub struct Members(pub [u64; 3]);
pub type Decision = Option<(EventKey, Report)>;

/// Only the tag values, the 418 niche, size and alignment are constrained.
#[repr(u16)]
pub enum Failure {
    Payload([u64; 12]) = 0,
    NotReported = 0x2e,
    Pruned = 0x2f,
    Unexpected { expected: Event, got: Event } = 0x39,
    AmountOutOfRange(u64) = 0x154,
    Last = 417,
}

/// Accessors keep the event and user borrows separate from the action.
pub trait DepositAction {
    fn usd(&self) -> u64;
    fn user(&self) -> &[u8; 20];
    fn event(&self) -> &EventKey;
}
impl DepositAction for Action {
    #[inline]
    fn usd(&self) -> u64 {
        self.usd
    }
    #[inline]
    fn user(&self) -> &[u8; 20] {
        &self.user
    }
    #[inline]
    fn event(&self) -> &EventKey {
        &self.event
    }
}

/// Native callees 0x3f0e280 and 0x3f0e670 stay relocatable direct calls.
pub mod calls {
    use super::*;
    extern "Rust" {
        fn external_reported(t: &Tracker, k: &EventKey, r: &Report) -> bool;
        fn external_vote(t: &mut Tracker, k: &EventKey, r: &Report, v: &Voter, s: &Sets, m: &Members) -> Decision;
    }
    #[inline(never)]
    pub fn reported(t: &Tracker, k: EventKey, r: Report) -> bool {
        unsafe { external_reported(t, &k, &r) }
    }
    #[inline(never)]
    pub fn vote(t: &mut Tracker, k: &EventKey, r: &Report, v: &Voter, s: &Sets, m: &Members) -> Decision {
        unsafe { external_vote(t, k, r, v, s, m) }
    }
}

/// The lookup is reached across a codegen unit, as for the withdrawal step.
pub mod lookup {
    use super::*;
    pub fn contains<K: Ord, V>(map: &SmallMap<K, V>, key: &K) -> bool {
        match map {
            SmallMap::Flat(rows) => rows.binary_search_by(|row| row.0.cmp(key)).is_ok(),
            SmallMap::Tree(tree) => tree.contains_key(key),
        }
    }
    /// Further key users keep this module in its own codegen unit.
    #[no_mangle]
    pub fn lookup_fill(a: &mut Vec<EventKey>, b: &mut Vec<(EventKey, Finished)>) {
        a.sort();
        a.dedup();
        a.sort_unstable();
        b.sort_by(|x, y| x.0.cmp(&y.0));
        b.reverse();
    }
}

pub mod step {
    use super::*;

    #[inline(never)]
    pub fn vote_deposit<A: DepositAction>(
        owner: &mut Owner,
        action: &A,
        voter: &Voter,
        sets: &Sets,
        members: &Members,
    ) -> Result<Decision, Failure> {
        let user = action.user();
        let event = action.event();
        let usd = action.usd();
        let key = *event;
        if usd < AMOUNT_LIMIT {
        } else {
            return Err(Failure::AmountOutOfRange(usd));
        }
        if key.event != Event::Deposit {
            return Err(Failure::Unexpected { expected: Event::Deposit, got: key.event });
        }
        if key.block_number <= owner.last_pruned {
            return Err(Failure::Pruned);
        }
        let report = Report { user: *user, usd };
        let finished = lookup::contains(&owner.finished, &key);
        if finished {
            // A finished event takes further votes only for a known report.
            if !calls::reported(&owner.votes, *event, report) {
                return Err(Failure::NotReported);
            }
        }
        let decision = calls::vote(&mut owner.votes, event, &report, voter, sets, members);
        if finished {
            return Ok(None);
        }
        Ok(decision)
    }

    #[no_mangle]
    pub fn deposit_step(o: &mut Owner, a: &Action, v: &Voter, s: &Sets, m: &Members) -> Result<Decision, Failure> {
        vote_deposit(o, a, v, s, m)
    }
}

/// Other users of the finished map keep both searches out of line.
pub mod fill {
    use super::*;
    macro_rules! users {
        ($($name:ident $value:ty;)*) => {$(
            #[no_mangle]
            pub fn $name(m: &mut SmallMap<EventKey, $value>, k: EventKey, j: &EventKey) -> bool {
                let find = |m: &SmallMap<EventKey, $value>, k: &EventKey| match m {
                    SmallMap::Flat(r) => r.binary_search_by(|x| x.0.cmp(k)).is_ok(),
                    SmallMap::Tree(t) => t.contains_key(k),
                };
                let (a, b) = (find(m, &k), find(m, j));
                m.remove(&k);
                a ^ b
            }
        )*};
    }
    users! { fill_a Finished; fill_b Finished; fill_c [u64; 9]; fill_d [u64; 9]; }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::{offset_of, size_of};

    thread_local!(static STUB: RefCell<(bool, Vec<u8>)> = const { RefCell::new((false, Vec::new())) });
    #[no_mangle]
    fn external_reported(_: &Tracker, k: &EventKey, r: &Report) -> bool {
        assert_eq!((k.log_index, r.usd), (3, 5_000_000));
        STUB.with_borrow_mut(|s| {
            s.1.push(b'R');
            s.0
        })
    }
    #[no_mangle]
    fn external_vote(_: &mut Tracker, k: &EventKey, r: &Report, _: &Voter, _: &Sets, _: &Members) -> Decision {
        STUB.with_borrow_mut(|s| s.1.push(b'V'));
        Some((*k, *r))
    }

    fn action() -> Action {
        let event = EventKey { block_number: 8, t: 2, event: Event::Deposit, log_index: 3, tx_hash: [9; 32] };
        Action { usd: 5_000_000, event, user: [7; 20] }
    }
    fn run(a: &Action, finished: Option<bool>, reported: bool) -> (Result<Decision, Failure>, Vec<u8>) {
        let row = (a.event, Finished { user: a.user, usd: a.usd, time: [0; 3] });
        let finished = match finished {
            None => SmallMap::Flat(VecDeque::new()),
            Some(false) => SmallMap::Flat(VecDeque::from([row])),
            Some(true) => SmallMap::Tree(BTreeMap::from([row])),
        };
        let mut o = Owner { head: [0; 3], votes: Tracker([0; 41]), finished, tail: [0; 10], last_pruned: 7 };
        STUB.set((reported, Vec::new()));
        let r = step::deposit_step(&mut o, a, &Voter([0; 33]), &Sets([0; 12]), &Members([0; 3]));
        (r, STUB.take().1)
    }

    #[test]
    fn native_layout() {
        assert_eq!((offset_of!(Action, event), offset_of!(Action, user), size_of::<Action>()), (8, 0x48, 0x60));
        assert_eq!((offset_of!(EventKey, block_number), offset_of!(EventKey, event)), (0, 0x38));
        assert_eq!((offset_of!(Report, usd), offset_of!(Report, user)), (0, 8));
        assert_eq!((offset_of!(Owner, votes), offset_of!(Owner, finished), offset_of!(Owner, last_pruned)), (0x18, 0x160, 0x1d0));
        assert_eq!((size_of::<Finished>(), size_of::<Result<Decision, Failure>>()), (0x28, 0x68));
    }
    #[test]
    fn gates_run_in_order_before_the_tracker() {
        let mut a = action();
        a.usd = AMOUNT_LIMIT;
        a.event.event = Event::FinalizedWithdrawal;
        a.event.block_number = 7;
        assert!(matches!(run(&a, None, false), (Err(Failure::AmountOutOfRange(AMOUNT_LIMIT)), t) if t.is_empty()));
        a.usd -= 1;
        assert!(matches!(run(&a, None, false), (Err(Failure::Unexpected { expected: Event::Deposit, got: Event::FinalizedWithdrawal }), t) if t.is_empty()));
        a.event.event = Event::Deposit;
        assert!(matches!(run(&a, None, false), (Err(Failure::Pruned), t) if t.is_empty()));
    }
    #[test]
    fn finished_deposits_need_a_known_report_and_hide_the_decision() {
        let a = action();
        let (r, t) = run(&a, None, false);
        assert_eq!((r.ok().unwrap().unwrap().0, t), (a.event, b"V".to_vec()));
        for tree in [false, true] {
            assert!(matches!(run(&a, Some(tree), false), (Err(Failure::NotReported), t) if t == b"R"));
            assert!(matches!(run(&a, Some(tree), true), (Ok(None), t) if t == b"RV"));
        }
    }
}
