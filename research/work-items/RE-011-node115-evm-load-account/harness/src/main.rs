//! Run the compared source against a separate model of one account load.
use journal::{second_code, status, Entry, EvmDb, Inner, LoadError, Table, View};
use journal_state::*;
use std::collections::HashMap;
use std::hint::black_box;
use std::sync::atomic::Ordering;

#[cfg(feature = "node-allocator")]
mod jem_shim;
#[cfg(feature = "node-allocator")]
#[global_allocator]
static ALLOCATOR: jem_shim::Jemalloc = jem_shim::Jemalloc;

const NOW: u32 = 3;
const OLD: Word = Word([4, 0, 0, 1]);

fn account(transaction: u32, status: u8) -> Account {
    let mut slots = Slots::default();
    slots.insert(ZERO, Slot { original: ZERO, present: OLD, transaction, cold: false });
    let info = Info { balance: OLD, nonce: 5, code_hash: Hash32([6; 32]), id: 0, code: None };
    Account { info, transaction, slots, status, original: None }
}

fn main() {
    let me = Address(black_box([7; 20]));
    let mut cases = 0;
    // `held`: 0 is no record, 1 a record of this transaction, 2 a record of an earlier one.
    for held in 0..3u32 {
        for bits in 0..16u8 {
            let flags = [1, COLD, DESTROYED_LOCALLY, CREATED_LOCALLY];
            let before = flags.iter().enumerate().filter(|(i, _)| bits >> i & 1 == 1).fold(0, |a, (_, f)| a | f);
            for root in 0..7 {
                for (warm, skip) in [(false, false), (false, true), (true, false), (true, true)] {
                    if held == 0 && bits != 0 || held != 0 && root != 0 {
                        continue;
                    }
                    let db = EvmDb { unread: [0; 4], accounts: Table { root: black_box(root) } };
                    let mut view = View(&db);
                    let mut list = WarmList::default();
                    if warm {
                        list.insert(me, HashMap::default());
                    }
                    let mut inner = Inner {
                        logs: [0; 3],
                        entries: vec![],
                        unread_30: [0; 3],
                        warm: Warm { unread: [0; 5], list },
                        unread_98: [0; 6],
                        state: HashMap::default(),
                        unread_f0: [0; 6],
                        transaction: NOW,
                    };
                    if held != 0 {
                        inner.state.insert(me, account(if held == 1 { NOW } else { 1 }, before));
                    }
                    let thin = THIN_DROPS.load(Ordering::Relaxed);
                    let loaded = inner.load_account(&mut view, me, black_box(skip)).map(|l| {
                        assert!(l.data.address == me && l.data.transaction == NOW);
                        l.cold
                    });
                    cases += 1;

                    // The model.
                    let stale = held == 2 || held == 1 && before & COLD != 0;
                    let looked_up = held == 0 || stale;
                    if looked_up && !warm && skip {
                        assert_eq!(loaded, Err(LoadError::ColdLoadSkipped));
                        assert!(inner.entries.is_empty() && inner.state.len() == usize::from(held != 0));
                        assert!(held == 0 || status(&mut inner.state, me) == before);
                        assert_eq!(THIN_DROPS.load(Ordering::Relaxed), thin);
                        continue;
                    }
                    assert_eq!(loaded, Ok(looked_up && !warm));
                    // A held record is journalled when it was stale, a new one only when it was cold.
                    let noted = stale || held == 0 && !warm;
                    let expected: &[Entry] = if noted { &[Entry::AccountWarmed { address: me }] } else { &[] };
                    assert_eq!(inner.entries, expected);
                    assert_eq!(THIN_DROPS.load(Ordering::Relaxed) - thin, u32::from(held == 0 && root == 4));
                    let kept = &inner.state[&me];
                    assert_eq!(kept.transaction, NOW);
                    let destroyed = stale && before & DESTROYED_LOCALLY != 0;
                    let (balance, nonce, hash, slots) = match (held, root) {
                        (0, 1) => (Word([1, 2, 3, 7]), 7, Hash32([9; 32]), 0),
                        (0, _) => (ZERO, 0, EMPTY_CODE, 0),
                        _ if destroyed => (ZERO, 0, EMPTY_CODE, 0),
                        _ => (OLD, 5, Hash32([6; 32]), 1),
                    };
                    assert!(kept.info.balance == balance && kept.info.nonce == nonce && kept.info.code_hash == hash);
                    assert_eq!(kept.slots.len(), slots);
                    let after = match held {
                        0 if root == 1 => 0,
                        0 => MISSING,
                        _ if stale => before & 1,
                        _ => before,
                    };
                    assert_eq!(kept.status, after);
                    assert_eq!(kept.original.is_some(), stale || held == 0 && root == 1);
                }
            }
        }
    }
    assert_eq!(second_code().0.kind, 0);
    println!("{cases} cases agree");
}
