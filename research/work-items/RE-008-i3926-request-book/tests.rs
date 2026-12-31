#[path = "state.rs"]
mod state;
use super::*;
use chrono::{Datelike, NaiveDate, TimeDelta as Dt, Timelike};
fn at(y: i32, m: u32, d: u32) -> NaiveDateTime {
    NaiveDate::from_ymd_opt(y, m, d)
        .unwrap()
        .and_hms_nano_opt(23, 59, 59, 123)
        .unwrap()
}
fn parts(t: NaiveDateTime) -> state::RequestTime {
    (
        t.date().num_days_from_ce(),
        t.time().num_seconds_from_midnight(),
        t.time().nanosecond(),
    )
}
fn new_store() -> Store {
    Store {
        prefix: [0; 69],
        entries: Default::default(),
        middle: [0; 13],
        writer: Default::default(),
        reserved: 0,
        counters: Default::default(),
        word: 0,
    }
}
#[test]
fn layout() {
    use std::mem::{offset_of, size_of};
    assert_eq!(
        [
            offset_of!(Store, entries),
            offset_of!(Store, writer),
            offset_of!(Store, counters),
            offset_of!(Store, word)
        ],
        [0x228, 0x2b0, 0x2c0, 0x2c8]
    );
    assert_eq!(
        [
            offset_of!(Pending, after),
            offset_of!(Pending, replies),
            offset_of!(Pending, started),
            offset_of!(Pending, last),
            offset_of!(Pending, done)
        ],
        [0, 8, 32, 44, 56]
    );
    assert_eq!(size_of::<(Hash, Pending)>(), 96);
    assert_eq!(size_of::<Option<Query>>(), 48);
}
#[test]
fn compare_decisions() {
    let mut count = 0;
    for prev in [
        at(2024, 2, 28),
        at(2024, 2, 29),
        at(2025, 12, 31),
        NaiveDateTime::MAX - Dt::nanoseconds(1),
    ] {
        let bound = prev
            .checked_add_signed(Dt::seconds(1))
            .unwrap_or(NaiveDateTime::MAX);
        assert_eq!(deadline(prev), bound);
        for shift in [-1, 0, 1] {
            let Some(now) = bound.checked_add_signed(Dt::nanoseconds(shift)) else {
                continue;
            };
            for pending in [false, true] {
                for reason in [0, 3, 5, 255] {
                    let mut store = new_store();
                    let mut book = state::RequestBook::new();
                    let key = [9; 32];
                    store.word = 11;
                    assert_eq!(request(&mut store, &prev, &key, 5).unwrap().after, 11);
                    assert_eq!(
                        state::decide(&mut book, key, 5, parts(prev), 11, |_| panic!()),
                        Some(11)
                    );
                    state::complete(&mut book, key, parts(prev)).unwrap();
                    book.get_mut(&key).unwrap().pending = pending;
                    let value = store.entries.get_mut(&key).unwrap();
                    value.last = Some(prev);
                    value.done = pending;
                    store.word = u64::MAX;
                    let accepted =
                        state::decide(&mut book, key, reason, parts(now), store.word, |old| {
                            assert_eq!(old, parts(prev));
                            parts(bound)
                        });
                    let reply = request(&mut store, &now, &key, reason);
                    assert_eq!(accepted, (!pending && shift >= 0).then_some(u64::MAX));
                    assert_eq!(reply.as_ref().map(|q| q.after), accepted);
                    if let Some(q) = reply {
                        assert_eq!(q.until, key);
                    }
                    let x = store.entries.get(&key).unwrap();
                    let y = &book[&key];
                    assert_eq!(
                        (x.after, x.done, parts(x.started), x.last.map(parts)),
                        (y.word, y.pending, y.requested_at, y.previous)
                    );
                    assert_eq!(x.replies, y.reasons);
                    assert!(x.replies.contains(&5) && x.replies.contains(&reason));
                    assert_eq!(
                        store.counters.lock().events(),
                        2 + u64::from(accepted.is_some())
                    );
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 88);
}
#[test]
fn change_storage() {
    for initial in [31, 32, 63, 64, 65] {
        for large in [false, true] {
            for hit in [false, true] {
                let mut db = new_store();
                let rows = (0..initial).map(|i| {
                    (
                        [i; 32],
                        Pending {
                            started: at(2020, 1, 1),
                            after: 7,
                            done: true,
                            last: None,
                            replies: [3].into(),
                        },
                    )
                });
                db.entries = if large {
                    entry::L1Map::Large(rows.collect())
                } else {
                    entry::L1Map::Small(rows.collect())
                };
                let key = if hit { [0; 32] } else { [255; 32] };
                let response = request(&mut db, &at(2024, 1, 1), &key, 5);
                assert_eq!(response.is_some(), !hit);
                assert_eq!(db.entries.len(), initial as usize + usize::from(!hit));
                assert_eq!(
                    db.entries.is_large(),
                    if large {
                        initial >= 32
                    } else {
                        !hit && initial >= 64
                    }
                );
                assert!(db.entries.get(&key).unwrap().replies.contains(&5));
                assert_eq!(db.counters.lock().events(), if hit { 0 } else { 2 });
            }
        }
    }
}
#[test]
fn report_paths() {
    use std::mem::{offset_of, size_of};
    use std::num::NonZeroI32;
    use std::sync::atomic::Ordering;
    assert_eq!(size_of::<Stream>(), 80);
    assert_eq!(
        [
            offset_of!(Writer, stream),
            offset_of!(Writer, day),
            offset_of!(Writer, last),
            offset_of!(Writer, hour),
            offset_of!(Writer, extra)
        ],
        [72, 152, 156, 168, 170]
    );
    assert_eq!(size_of::<Report>(), 48);
    for mask in 0..16 {
        let mut db = new_store();
        db.word = 12;
        let mut w = db.writer.lock();
        w.stream = (mask & 1 != 0).then(Stream::default);
        w.day = NonZeroI32::new(mask & 2);
        w.dir = "replacement".to_string();
        w.extra = u8::from(mask & 4 != 0);
        ENABLED.store(mask & 8 != 0, Ordering::Relaxed);
        drop(w);
        let key = [5; 32];
        let t = at(2024, 2, 29);
        assert_eq!(request(&mut db, &t, &key, 1).unwrap().after, 12);
        assert!(request(&mut db, &t, &key, 2).is_none());
        db.entries.get_mut(&key).unwrap().done = false;
        db.word = 13;
        assert_eq!(request(&mut db, &t, &key, 3).unwrap().after, 13);
        let w = db.writer.lock();
        assert_eq!(w.stream.is_some(), mask & 1 != 0);
        if let Some(out) = &w.stream {
            let records = if mask & 2 != 0 { 1 } else { 2 };
            assert_eq!(out.label == "replacement", mask & 2 != 0);
            assert_eq!(
                out.slots[..5],
                [records, if mask & 12 == 12 { records } else { 0 }, 13, 3, 5]
            );
            assert_eq!(w.last, NaiveDateTime::MAX);
        } else {
            assert_eq!(w.last, NaiveDateTime::default());
        }
        assert_eq!(db.counters.lock().events(), 3);
    }
    ENABLED.store(false, Ordering::Relaxed);
}
