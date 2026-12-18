//! Direct forward callee 0x5b57860. Only the call sites and projections
//! are compared. The inner callbacks are opaque ABI boundaries.
#[inline(always)]
fn observe(s: &mut State, e: &Event) {
    if s.sink[0] != 1 << 63 {
        #[cfg(not(test))]
        let now = chrono::Utc::now();
        #[cfg(test)]
        let now = DateTime::<Utc>::UNIX_EPOCH;
        send(&mut s.sink, &now, Borrowed { time: now, e });
    }
}
use chrono::{DateTime, Utc};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
type Hash = [u8; 32];
#[repr(C)]
pub struct State {
    items: [u64; 31],
    blocks: [u64; 31],
    queue: [u64; 31],
    sink: [u64; 32],
}
#[repr(C)]
struct Row([u8; 336]);
#[repr(C)]
pub struct Event {
    before: [u64; 68],
    id: u64,
    meta: [u64; 27],
    state: AtomicU64,
    flag: u8,
    hash: std::cell::Cell<Hash>,
    gap: [u8; 7],
    rows: Vec<Row>,
    tail: [u64; 19],
}
impl Drop for Event {
    #[inline(never)]
    fn drop(&mut self) {
        black_box((|_: &mut Event| {}) as fn(_))(self);
    }
}
#[repr(C)]
struct Borrowed<'a> {
    time: DateTime<Utc>,
    e: &'a Event,
}
#[inline(never)]
fn send(s: &mut [u64; 32], t: &DateTime<Utc>, e: Borrowed<'_>) {
    #[cfg(test)]
    {
        assert_eq!(e.time, *t);
        s[1] += 1;
    }
    #[cfg(not(test))]
    black_box((|_: &mut [u64; 32], _: &DateTime<Utc>, _: Borrowed<'_>| {}) as fn(_, _, _))(s, t, e);
}
#[inline(never)]
fn store(s: &mut [u64; 31], e: Event) {
    #[cfg(not(test))]
    black_box((s, e));
    #[cfg(test)]
    {
        s[0] = e.id;
    }
}
#[inline(never)]
#[cold]
fn cache(state: &AtomicU64, e: &Event) {
    #[cfg(test)]
    {
        state.store(2, Ordering::Release);
        e.hash.set([81; 32]);
    }
    #[cfg(not(test))]
    black_box((|_: &AtomicU64, _: &Event| {}) as fn(_, _))(state, e);
}
#[inline(never)]
fn resolve(row: &Row) -> &Hash {
    black_box((|r: &Row| r.0[..32].try_into().unwrap()) as fn(&Row) -> &Hash)(row)
}
#[repr(C)]
struct Record<'a, T>(Hash, &'a T);
#[inline(never)]
fn insert<T>(s: &mut [u64; 31], r: Record<'_, T>) {
    #[cfg(test)]
    {
        s[0] += 1;
        s[1] = u64::from(r.0[0]);
    }
    #[cfg(not(test))]
    {
        black_box(std::mem::size_of::<T>());
        black_box((|_: &mut [u64; 31], _: Record<'_, T>| {}) as fn(_, _))(s, r);
    }
}
#[unsafe(no_mangle)]
pub fn route(s: &mut State, e: Event) {
    observe(s, &e);
    let id = e.id;
    if e.state.load(Ordering::Acquire) != 2 {
        cache(&e.state, &e);
    }
    let h = e.hash.get();
    insert(&mut s.blocks, Record(h, &id));
    for (idx, row) in e.rows.iter().enumerate() {
        insert(&mut s.items, Record(*resolve(row), &(id, idx)));
    }
    store(&mut s.queue, e);
}
fn main() {
    black_box(route as fn(&mut State, Event));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    #[test]
    fn layout() {
        assert_eq!(size_of::<Event>(), 0x3e0);
        assert_eq!(offset_of!(Event, id), 0x220);
        assert_eq!(offset_of!(Event, state), 0x300);
        assert_eq!(offset_of!(Event, hash), 0x309);
        assert_eq!(offset_of!(Event, rows), 0x330);
        assert_eq!(size_of::<Row>(), 0x150);
        assert_eq!(offset_of!(State, sink), 0x2e8);
        assert_eq!(offset_of!(State, blocks), 0xf8);
        assert_eq!(offset_of!(State, queue), 0x1f0);
    }
    #[test]
    fn conditional_observation_and_cache() {
        for active in [false, true] {
            for ready in [false, true] {
                for count in [0, 1, 3] {
                    let mut s = State {
                        items: [0; 31],
                        blocks: [0; 31],
                        queue: [0; 31],
                        sink: [0; 32],
                    };
                    if !active {
                        s.sink[0] = 1 << 63;
                    }
                    let e = Event {
                        before: [0; 68],
                        id: 25,
                        meta: [0; 27],
                        state: AtomicU64::new(if ready { 2 } else { 0 }),
                        flag: 0,
                        hash: std::cell::Cell::new([66; 32]),
                        gap: [0; 7],
                        rows: (1..=count).map(|i| Row([i as u8; 336])).collect(),
                        tail: [0; 19],
                    };
                    route(&mut s, e);
                    assert_eq!(s.sink[1], u64::from(active));
                    assert_eq!(s.blocks[..2], [1, if ready { 66 } else { 81 }]);
                    assert_eq!(s.items[..2], [count, count]);
                    assert_eq!(s.queue[0], 25);
                }
            }
        }
    }
}
