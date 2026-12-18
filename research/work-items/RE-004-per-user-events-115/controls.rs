//! Deterministic test doubles for the builder, clock, conversion and send.
use super::*;
use std::cell::RefCell;
#[derive(Default)]
struct Trace {
    sequence: String,
    sent: Vec<(User, u64)>,
    fail: bool,
}
thread_local! {static TRACE:RefCell<Trace>=RefCell::default();}
pub(super) fn build(
    time: &[u32; 3],
    pair: usize,
    value: u64,
    amount: u64,
    price: f64,
    extra: u64,
    meta: &[usize; 6],
) -> Event {
    assert_eq!(
        (*time, pair, value, price.to_bits(), extra, *meta),
        ([1, 2, 3], 45, 9, (-0.0f64).to_bits(), 7, [17; 6])
    );
    TRACE.with_borrow_mut(|t| t.sequence.push('B'));
    Event {
        head: [amount; 4],
        a: "a".into(),
        b: "b".into(),
        c: (amount > 0).then(|| "c".into()),
        rest: [0; 23],
    }
}
pub(super) fn now() -> [u32; 3] {
    TRACE.with_borrow_mut(|t| t.sequence.push('N'));
    [4, 5, 6]
}
pub(super) fn convert(e: &Event) -> Output {
    TRACE.with_borrow_mut(|t| t.sequence.push('C'));
    Output([e.head[0]; 37])
}
pub(super) fn send(sink: &mut Sink, delay: bool, now: &[u32; 3], row: Row, header: &[u64; 3]) {
    assert_eq!(
        (sink.file.as_str(), delay, *now, *header),
        ("test", true, [4, 5, 6], [9, 8, 7])
    );
    TRACE.with_borrow_mut(|t| {
        t.sequence.push('S');
        if t.fail {
            panic!("send failed")
        }
        t.sent.push((row.0, row.1.0[36]));
    })
}
fn run(active: bool, amounts: Map) {
    let mut state = State {
        pad: [0; 0x478],
        sink: active.then(|| Sink {
            file: "test".into(),
        }),
        pad2: [0; 0xb50 - 0x478 - size_of::<Option<Sink>>()],
        header: [9, 8, 7],
        delay: true,
    };
    emit(
        &mut state,
        Input {
            value: 9,
            rate: -0.,
            amounts,
            meta: &[17; 6],
            pair: 45,
            extra: 7,
            time: [1, 2, 3],
        },
    );
}
#[test]
fn layouts() {
    use std::mem::offset_of;
    assert_eq!(
        (
            offset_of!(State, sink),
            offset_of!(State, header),
            offset_of!(State, delay)
        ),
        (0x478, 0xb50, 0xb68)
    );
    assert_eq!(
        (
            offset_of!(Input, amounts),
            offset_of!(Input, meta),
            offset_of!(Input, time)
        ),
        (16, 48, 72)
    );
    assert_eq!(
        (
            size_of::<(User, u64)>(),
            offset_of!(Event, c),
            size_of::<Event>(),
            offset_of!(Row, 1),
            size_of::<Row>()
        ),
        (32, 80, 288, 24, 320)
    );
}
#[test]
fn absent_sink_or_empty() {
    run(false, Map::Large([([1; 20], 1)].into()));
    run(false, Map::Small([([2; 20], 2)].into()));
    run(true, Map::Large(BTreeMap::new()));
    run(true, Map::Small(VecDeque::with_capacity(10)));
    TRACE.with_borrow(|t| assert!(t.sequence.is_empty()));
}
#[test]
fn wrapped_deque_keeps_repeats_and_zero() {
    let mut d = VecDeque::with_capacity(3);
    d.extend([([7; 20], 7), ([2; 20], 0), ([1; 20], 1)]);
    d.pop_front();
    d.push_back(([2; 20], u64::MAX));
    assert!(!d.as_slices().1.is_empty());
    run(true, Map::Small(d));
    TRACE.with_borrow(|t| {
        assert_eq!(t.sequence, "BNCSBNCSBNCS");
        assert_eq!(t.sent, [([2; 20], 0), ([1; 20], 1), ([2; 20], u64::MAX)])
    });
}
#[test]
fn ordered_tree_across_nodes() {
    let rows: Vec<_> = (0u8..40).map(|i| ([i; 20], i as u64)).collect();
    run(true, Map::Large(rows.iter().rev().copied().collect()));
    TRACE.with_borrow(|t| {
        assert_eq!(t.sent, rows);
        assert_eq!(t.sequence, "BNCS".repeat(40));
    });
}
#[test]
fn send_unwind_stops_loop() {
    TRACE.with_borrow_mut(|t| t.fail = true);
    assert!(
        std::panic::catch_unwind(|| run(true, Map::Large([([1; 20], 1), ([2; 20], 2)].into())))
            .is_err()
    );
    TRACE.with_borrow(|t| assert_eq!(t.sequence, "BNCS"));
}
