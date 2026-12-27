#![forbid(unsafe_code)]
use dep::*;
use std::hint::black_box;
#[inline(always)]
fn check(a: &mut Address, s: &State, k: u64) -> bool {
    eligible(&s.books, a, k, 0)
}
// Layout model: Current = 2, Other = 0/1, Skip = 3.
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
fn release(e: &mut Outcome) {
    #[cfg(test)]
    tests::record((e.tag as u64, 255, None));
    black_box(e);
}
#[inline(always)]
fn discard(mut e: Outcome) {
    release(&mut e)
}
#[inline(always)]
fn ignore(e: Outcome) {
    if e.tag != 418 {
        discard(e)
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
fn missing(s: &State, key: u64) -> bool {
    let i = &s.index;
    if i.tag == 1 << 63 {
        (if i.root == 0 {
            std::hint::cold_path();
            true
        } else {
            false
        }) || tree(i.root, i.height, &key).is_err()
    } else {
        ring(i, &key).is_err()
    }
}
#[inline(never)]
fn dispatch(
    s: &mut State,
    a: &mut Address,
    k: u64,
    mode: u8,
    limit: Option<u64>,
    x: bool,
    y: bool,
) -> Outcome {
    #[cfg(test)]
    {
        tests::record((k, mode, limit));
        if s.prefix[0] == mode {
            return Outcome {
                tag: 9,
                rest: [0; 110],
            };
        }
    }
    black_box((s, a, k, mode, limit, x, y));
    black_box(Outcome {
        tag: 418,
        rest: [0; 110],
    })
}
#[inline(never)]
fn transfer(
    s: &mut State,
    a: &Address,
    k: u64,
    src: Option<u64>,
    dst: Option<u64>,
    limit: Option<u64>,
) -> Outcome {
    #[cfg(test)]
    tests::record((k, 254, dst));
    black_box((s, a, k, src, dst, limit));
    black_box(Outcome {
        tag: 418,
        rest: [0; 110],
    })
}
#[inline(never)]
pub fn move_collateral(
    s: &mut State,
    a: &Address,
    k: u64,
    dst: Option<u64>,
    plan: &Plan,
    x: bool,
    y: bool,
) {
    'work: {
        match *plan {
            Plan::Current => {
                if !missing(s, k) {
                    ignore(dispatch(s, &mut a.clone(), k, 3, None, x, y));
                    // Keep the by-value account copy visible across the crate boundary.
                    if check(&mut black_box(*a), s, k) {
                        ignore(dispatch(s, &mut a.clone(), k, 0, None, x, y));
                    }
                }
                break 'work;
            }
            Plan::Other(Some((ref other, ref amount))) => {
                let amount = *amount;
                // Scheduling constraint on the two loads, no hardware fence.
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                let other = *other;
                if !missing(s, other) {
                    let result = dispatch(s, &mut a.clone(), other, 3, Some(amount), x, y);
                    if result.tag != 418 {
                        return discard(result);
                    }
                }
            }
            _ => {}
        }
        if !missing(s, k) {
            ignore(dispatch(s, &mut a.clone(), k, 3, None, x, y));
        }
    }
    ignore(transfer(s, a, k, None, dst, None));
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
    thread_local! {static EVENTS:RefCell<Vec<Event>>=const{RefCell::new(Vec::new())};}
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
}
