//! Run the compared source against a separate model of one storage write.
use journal::{sstore_checked, Db, Inner, Journal};
use journal_state::{Account, Address, Entry, HostError, Slot, Word, TOUCHED};
use std::collections::HashMap;
use std::hint::black_box;

const ME: Address = Address([7; 20]);
const KEY: Word = Word([3, 5, 0, 1 << 63]);
const DB: u64 = 0x55;

#[derive(Clone, Copy, PartialEq)]
enum Slots {
    Missing,
    Warm,
    Cold,
    OldTransaction,
}

fn journal(account: bool, touched: bool, slots: Slots, value: Word) -> Journal {
    let mut state = HashMap::new();
    if account {
        let mut map = HashMap::new();
        if slots != Slots::Missing {
            let transaction = if slots == Slots::OldTransaction { 1 } else { 2 };
            let slot = Slot { original: Word([9; 4]), present: value, transaction, cold: slots == Slots::Cold };
            map.insert(KEY, slot);
        }
        let status = if touched { TOUCHED | 1 } else { 1 };
        state.insert(ME, Account { slots: map, unread_30: [0; 11], unread_88: 0, status });
    }
    Journal {
        unread_000: [0; 0x4e],
        inner: Inner {
            unread_270: [0; 3],
            entries: Vec::new(),
            unread_2a0: [0; 8],
            loads: 0,
            unread_2e8: [0; 10],
            state,
            unread_368: [0; 5],
            transaction: 2,
        },
        db: Db(DB),
    }
}

fn main() {
    let mut cases = 0;
    for account in [false, true] {
        for touched in [false, true] {
            for slots in [Slots::Missing, Slots::Warm, Slots::Cold, Slots::OldTransaction] {
                for skip in [false, true] {
                    for plain in [false, true] {
                        for changed_limb in [None, Some(0), Some(1), Some(2), Some(3)] {
                            let loaded = Word([DB ^ KEY.0[0], KEY.0[1], 7, 0]);
                            let before = if slots == Slots::Missing { loaded } else { Word([4, 0, 6, 2]) };
                            let mut new = before;
                            if let Some(limb) = changed_limb {
                                new.0[limb] ^= 1 << 40;
                            }
                            let mut j = black_box(journal(account, touched, slots, before));
                            let got = sstore_checked(&mut j, ME, KEY, new, black_box(skip), black_box(plain));

                            // The model: expected journal, result and state.
                            let cold = slots != Slots::Warm;
                            let refused = !account || (cold && skip && !plain);
                            let mut entries = vec![];
                            if account && !touched {
                                entries.push(Entry::Touched { address: ME });
                            }
                            if refused {
                                assert_eq!(got.err(), Some(HostError::Skipped));
                            } else {
                                if cold {
                                    entries.push(Entry::WarmedSlot { address: ME, key: KEY });
                                }
                                if changed_limb.is_some() {
                                    entries.push(Entry::Storage { address: ME, key: KEY, previous: before });
                                }
                                let original = if slots == Slots::Missing { before } else { Word([9; 4]) };
                                let (done, was_cold) = got.unwrap();
                                assert_eq!((done.original, done.present, done.new, was_cold), (original, before, new, cold));
                                assert_eq!(j.inner.state[&ME].slots[&KEY].present, new);
                            }
                            assert_eq!(j.inner.entries, entries);
                            if account {
                                assert_eq!(j.inner.state[&ME].status, TOUCHED | 1);
                            }
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    println!("{cases} cases agree");
}
