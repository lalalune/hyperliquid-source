#![forbid(unsafe_code)]
use dep::{eligible, Address, Books};
use std::hint::black_box;

const SUCCESS: u16 = 0x1a2;

#[inline(always)]
fn side_eligible(account: &mut Address, state: &State, key: u64) -> bool {
    eligible(&state.books, account, key, 0)
}

// Inferred layout for this compiler. Current uses tag 2 and Other carries an optional pair.
pub enum Plan {
    Current,
    Other(Option<(u64, u64)>),
    Skip,
}

#[repr(C)]
pub struct Index {
    tag: u64,
    root: u64,
    height: u64,
}

#[repr(C)]
pub struct State {
    prefix: [u8; 0x670],
    books: Books,
    index: Index,
}

#[repr(C, align(16))]
struct Outcome {
    tag: u16,
    rest: [u8; 110],
}

// The out-of-window calls are opaque. Tests supply one-key lookups and a call trace.
#[inline(never)]
fn release(outcome: &mut Outcome) {
    #[cfg(test)]
    tests::record((u64::from(outcome.tag), 255, None));
    black_box(outcome);
}

#[inline(always)]
fn discard(mut outcome: Outcome) {
    release(&mut outcome)
}

#[inline(always)]
fn ignore(outcome: Outcome) {
    if outcome.tag != SUCCESS {
        discard(outcome)
    }
}

#[inline(never)]
fn tree(root: u64, height: u64, key: &u64) -> Result<[u64; 3], [u64; 3]> {
    #[cfg(test)]
    if root == *key {
        return Ok([0; 3]);
    }
    black_box((root, height, key));
    black_box(Err([0; 3]))
}

#[inline(never)]
fn ring(index: &Index, key: &u64) -> Result<usize, usize> {
    #[cfg(test)]
    if index.root == *key {
        return Ok(0);
    }
    black_box((index, key));
    black_box(Err(0))
}

#[inline(always)]
fn missing(state: &State, key: u64) -> bool {
    let index = &state.index;
    if index.tag == 1 << 63 {
        if index.root == 0 {
            std::hint::cold_path();
            return true;
        }
        tree(index.root, index.height, &key).is_err()
    } else {
        ring(index, &key).is_err()
    }
}

#[inline(never)]
fn dispatch(
    state: &mut State,
    account: &mut Address,
    key: u64,
    mode: u8,
    limit: Option<u64>,
    x: bool,
    y: bool,
) -> Outcome {
    #[cfg(test)]
    {
        tests::record((key, mode, limit));
        if state.prefix[0] == mode {
            return Outcome {
                tag: 9,
                rest: [0; 110],
            };
        }
    }
    black_box((state, account, key, mode, limit, x, y));
    black_box(Outcome {
        tag: SUCCESS,
        rest: [0; 110],
    })
}

#[inline(never)]
fn transfer(
    state: &mut State,
    account: &Address,
    key: u64,
    source: Option<u64>,
    destination: Option<u64>,
    limit: Option<u64>,
) -> Outcome {
    #[cfg(test)]
    {
        tests::record((key, 254, destination));
        if state.prefix[0] == 254 {
            return Outcome {
                tag: 9,
                rest: [0; 110],
            };
        }
    }
    black_box((state, account, key, source, destination, limit));
    black_box(Outcome {
        tag: SUCCESS,
        rest: [0; 110],
    })
}

#[inline(never)]
pub fn move_collateral(
    state: &mut State,
    account: &Address,
    key: u64,
    destination: Option<u64>,
    plan: &Plan,
    x: bool,
    y: bool,
) {
    // Each dispatch receives a fresh copy of the account.
    'dispatches: {
        match *plan {
            Plan::Current => {
                if !missing(state, key) {
                    ignore(dispatch(state, &mut { *account }, key, 3, None, x, y));
                    // Keep the by-value account copy visible across the crate boundary.
                    if side_eligible(&mut black_box(*account), state, key) {
                        ignore(dispatch(state, &mut { *account }, key, 0, None, x, y));
                    }
                }
                break 'dispatches;
            }
            Plan::Other(Some((ref other, ref amount))) => {
                let amount = *amount;
                // Scheduling constraint on the two loads, no hardware fence.
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                let other = *other;
                if !missing(state, other) {
                    let result = dispatch(state, &mut { *account }, other, 3, Some(amount), x, y);
                    if result.tag != SUCCESS {
                        return discard(result);
                    }
                }
            }
            _ => {}
        }
        if !missing(state, key) {
            ignore(dispatch(state, &mut { *account }, key, 3, None, x, y));
        }
    }
    ignore(transfer(state, account, key, None, destination, None));
}

// Retain both Rust call signatures, including unused optional arguments.
fn main() {
    black_box(
        transfer as fn(&mut State, &Address, u64, Option<u64>, Option<u64>, Option<u64>) -> Outcome,
    );
    black_box(move_collateral as fn(&mut State, &Address, u64, Option<u64>, &Plan, bool, bool));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    type Event = (u64, u8, Option<u64>);
    thread_local! {
        static EVENTS: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
    }
    pub fn record(e: Event) {
        EVENTS.with_borrow_mut(|v| v.push(e));
    }
    const MOVE: Event = (7, 254, Some(2));
    const PRIMARY: Event = (7, 3, None);
    const DROP: Event = (9, 255, None);
    fn run(plan: Plan, tag: u64, key: u64, eligible: bool, fail: u8) -> Vec<Event> {
        let mut s = State {
            prefix: [fail; 0x670],
            books: Books([eligible as u64; 11]),
            index: Index {
                tag,
                root: key,
                height: 0,
            },
        };
        move_collateral(&mut s, &[1; 20], 7, Some(2), &plan, true, false);
        EVENTS.with_borrow_mut(std::mem::take)
    }

    #[test]
    fn layouts() {
        assert_eq!(std::mem::offset_of!(State, books), 0x670);
        assert_eq!(std::mem::offset_of!(State, index), 0x6c8);
        assert_eq!(std::mem::size_of::<Outcome>(), 112);
        assert_eq!(std::mem::size_of::<Plan>(), 24);
    }

    #[test]
    fn empty_tree_skips_dispatch() {
        assert_eq!(run(Plan::Current, 1 << 63, 0, true, 9), [MOVE]);
    }

    #[test]
    fn tree_hit_probes_both_modes() {
        assert_eq!(
            run(Plan::Current, 1 << 63, 7, true, 9),
            [PRIMARY, (7, 0, None), MOVE]
        );
    }

    #[test]
    fn ring_hit_and_ineligible() {
        assert_eq!(run(Plan::Current, 0, 7, false, 9), [PRIMARY, MOVE]);
    }

    #[test]
    fn primary_failure_continues() {
        assert_eq!(
            run(Plan::Current, 0, 7, true, 3),
            [PRIMARY, DROP, (7, 0, None), MOVE]
        );
    }

    #[test]
    fn secondary_failure_stops() {
        assert_eq!(
            run(Plan::Other(Some((5, 99))), 0, 5, true, 3),
            [(5, 3, Some(99)), DROP]
        );
    }

    #[test]
    fn secondary_success_continues() {
        assert_eq!(
            run(Plan::Other(Some((7, 99))), 0, 7, true, 9),
            [(7, 3, Some(99)), PRIMARY, MOVE]
        );
    }

    #[test]
    fn remaining_plans() {
        for p in [Plan::Other(None), Plan::Skip] {
            assert_eq!(run(p, 0, 7, true, 9), [PRIMARY, MOVE]);
        }
    }

    #[test]
    fn secondary_miss_falls_through_to_primary() {
        assert_eq!(
            run(Plan::Other(Some((5, 99))), 1 << 63, 7, true, 9),
            [PRIMARY, MOVE]
        );
    }

    #[test]
    fn mode_zero_failure_still_transfers() {
        assert_eq!(
            run(Plan::Current, 0, 7, true, 0),
            [PRIMARY, (7, 0, None), DROP, MOVE]
        );
    }

    #[test]
    fn transfer_failure_is_released() {
        assert_eq!(run(Plan::Current, 0, 5, true, 254), [MOVE, DROP]);
    }

    #[test]
    fn secondary_tree_failure_preserves_zero_limit() {
        assert_eq!(
            run(Plan::Other(Some((5, 0))), 1 << 63, 5, true, 3),
            [(5, 3, Some(0)), DROP]
        );
    }
}
