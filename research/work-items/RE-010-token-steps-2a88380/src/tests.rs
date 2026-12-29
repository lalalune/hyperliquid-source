use super::*;
use std::cell::RefCell;
use std::mem::{align_of, offset_of, size_of};
use target_mod::target_fn;

const USER: Address = *b"0123456789abcdefghij";
const VALUE: TokenMeta = TokenMeta([0; 22]);
const ARG4: u64 = 0x1234_5678_90ab_cdef;
const ARG5: u64 = 0xffff_ffff_0000_0001;

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Start,
    Side(u32),
    Check,
    Drop(u8),
}
use Event::*;

#[derive(Default)]
struct Trace {
    events: Vec<Event>,
    token: u64,
    fail: u8,
    replace: Option<Map>,
}

thread_local! {
    static TRACE: RefCell<Trace> = RefCell::default();
}

fn emit(user: Address, token: u64, event: Event) {
    assert_eq!(user, USER);
    TRACE.with_borrow_mut(|t| {
        assert_eq!(token, t.token);
        t.events.push(event);
    });
}

fn outcome(bit: u8) -> Result<u64, Error> {
    if TRACE.with_borrow(|t| t.fail & bit != 0) {
        Err(Error::Opaque([bit.into(); 6]))
    } else {
        Ok(u64::MAX)
    }
}

pub(super) fn record_drop(e: &Error) {
    let Error::Opaque(words) = e else {
        panic!("unknown error")
    };
    assert_eq!(*words, [words[0]; 6]);
    TRACE.with_borrow_mut(|t| t.events.push(Drop(words[0] as u8)));
}

pub(super) fn step_one(
    ex: &mut Exchange,
    user: Address,
    token: u64,
    arg4: u64,
    arg5: u64,
    opt: Option<u64>,
    extra: u64,
) -> Result<u64, Error> {
    assert_eq!((arg4, arg5, opt, extra), (ARG4, ARG5, None, 0));
    emit(user, token, Start);
    if let Some(map) = TRACE.with_borrow_mut(|t| t.replace.take()) {
        ex.sub.tokens = map;
    }
    outcome(1)
}

pub(super) fn step_two(
    ex: &mut Exchange,
    user: &mut Address,
    token: u64,
    side: u32,
    opt: Option<u64>,
    a: u8,
    b: u8,
) -> Result<u64, Error> {
    assert_eq!((opt, a, b), (None, 2, 3));
    emit(*user, token, Side(side));
    user.fill(0);
    ex.sub.data[1] = side as u8;
    outcome(if side == 2 { 2 } else { 4 })
}

pub(super) unsafe fn check_sub(sub: &mut SubState, user: Address, token: u64, mode: u32) -> bool {
    assert_eq!((mode, sub.data[1]), (1, 2));
    emit(user, token, Check);
    sub.data[0] != 0
}

fn run(map: Map, token: u64, proceed: bool, fail: u8, replace: Option<Map>) -> Vec<Event> {
    TRACE.replace(Trace {
        events: Vec::new(),
        token,
        fail,
        replace,
    });
    let mut ex = Exchange {
        pad: [0; 0x670],
        sub: SubState {
            data: [0; 0x58],
            tokens: map,
            other: [0; 0x30],
        },
    };
    ex.sub.data[0] = proceed as u8;
    target_fn(&mut ex, USER, token, ARG4, ARG5);
    TRACE.take().events
}

#[path = "../tests/fixtures.rs"]
mod fixtures;
use fixtures::{small, tree};

#[test]
fn projections_match_the_accessed_offsets() {
    assert_eq!(size_of::<Address>(), 20);
    assert_eq!(size_of::<(u64, TokenMeta)>(), 0xb8);
    assert_eq!(size_of::<Map>(), 32);
    assert_eq!(offset_of!(Exchange, sub), 0x670);
    assert_eq!(offset_of!(Exchange, sub.tokens), 0x6c8);
    assert_eq!(offset_of!(Node, keys), 0x798);
    assert_eq!(offset_of!(Node, len), 0x7f2);
    assert_eq!(offset_of!(Node, edges), 0x7f8);
    assert_eq!(size_of::<external_callees::SearchResult>(), 32);
    assert_eq!(size_of::<Result<u64, Error>>(), 112);
    assert_eq!((size_of::<Error>(), align_of::<Error>()), (112, 16));
}

#[test]
fn deque_misses_stop_after_the_initial_step() {
    for key in [0, 2, u64::MAX] {
        assert_eq!(run(small(&[1, 3]), key, true, 0, None), [Start]);
    }
}

#[test]
fn wrapped_deque_searches_both_slices() {
    let mut rows = Rows::with_capacity(8);
    let cap = rows.capacity() as u64;
    rows.extend((0..cap).map(|k| (k, VALUE)));
    for k in cap..cap + 3 {
        rows.pop_front();
        rows.push_back((k, VALUE));
    }
    assert!(!rows.as_slices().1.is_empty());
    for key in [3, cap + 2] {
        assert_eq!(
            run(Map::Small(rows.clone()), key, true, 0, None),
            [Start, Side(2), Check, Side(1)]
        );
    }
}

#[test]
fn null_tree_root_stops_before_the_predicate() {
    let empty = Map::Tree(Tree {
        root: None,
        height: 0,
        len: 0,
    });
    assert_eq!(run(empty, 0, true, 0, None), [Start]);
}

#[test]
fn tree_hits_root_and_descends_in_unsigned_order() {
    for key in [0, 1 << 63, u64::MAX] {
        assert_eq!(
            run(tree(), key, true, 0, None),
            [Start, Side(2), Check, Side(1)]
        );
    }
}

#[test]
fn tree_missing_edge_result_stops_processing() {
    for key in [2, (1 << 63) + 1] {
        assert_eq!(run(tree(), key, true, 0, None), [Start]);
    }
}

#[test]
fn predicate_false_suppresses_only_the_final_side() {
    assert_eq!(run(small(&[0]), 0, false, 0, None), [Start, Side(2), Check]);
}

#[test]
fn each_error_is_dropped_once_before_the_next_operation() {
    assert_eq!(
        run(tree(), 3, true, 7, None),
        [Start, Drop(1), Side(2), Drop(2), Check, Side(1), Drop(4)]
    );
}

#[test]
fn initial_error_still_observes_a_new_map() {
    assert_eq!(
        run(small(&[]), 1, false, 1, Some(tree())),
        [Start, Drop(1), Side(2), Check]
    );
}

#[test]
fn removal_by_first_step_prevents_both_sides() {
    assert_eq!(run(tree(), 1, true, 0, Some(small(&[]))), [Start]);
}
