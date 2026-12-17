// MIT. Synthetic ownership fixtures; never links captured code.
mod recovery;
use recovery::{funding_complete, Record, Row};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static WATCH: [AtomicUsize; 3] = [const { AtomicUsize::new(0) }; 3];
static FREED: [AtomicUsize; 3] = [const { AtomicUsize::new(0) }; 3];
static ORDER: AtomicUsize = AtomicUsize::new(0);
extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn free(p: *mut u8);
}
#[no_mangle]
pub unsafe extern "C" fn funding_allocate(size: usize) -> *mut u8 {
    ALLOCS.fetch_add(1, SeqCst);
    malloc(size)
}
#[no_mangle]
pub unsafe extern "C" fn funding_release(p: *mut u8, _: usize, flags: usize) {
    assert_eq!(flags, 0);
    for i in 0..3 {
        if WATCH[i].load(SeqCst) == p as usize {
            assert_eq!(FREED[i].load(SeqCst), 0);
            FREED[i].store(ORDER.fetch_add(1, SeqCst) + 1, SeqCst);
        }
    }
    free(p);
}
fn main() {
    assert_eq!(std::mem::size_of::<Record>(), 72);
    assert_eq!(std::mem::size_of::<Row>(), 104);
    let mut cases = 0;
    for capacity in [0, 1, 2, 7, 64, 65, 129] {
        for len in [0, 1, 2, 7, 64, 65, 129] {
            if len > capacity {
                continue;
            }
            for nested in [0, 1, 3] {
                let mut rows = Vec::with_capacity(capacity);
                for i in 0..len {
                    let mut records = Vec::with_capacity(nested + 2);
                    for j in 0..nested {
                        records.push(Record {
                            words: [j as u64; 5],
                            user: [i as u8; 20],
                            time: [1, 2, 3],
                        });
                    }
                    rows.push(Row {
                        user: [i as u8; 20],
                        records,
                        total: i as i64,
                        summary: [i as u64; 6],
                    });
                }
                let pointer = rows.as_ptr();
                let cap = rows.capacity();
                for a in &FREED {
                    a.store(0, SeqCst);
                }
                ORDER.store(0, SeqCst);
                WATCH[0].store(
                    if len > 0 {
                        rows[0].records.as_ptr() as usize
                    } else {
                        0
                    },
                    SeqCst,
                );
                WATCH[1].store(if cap > 0 { pointer as usize } else { 0 }, SeqCst);
                WATCH[2].store(0, SeqCst);
                let before = ALLOCS.load(SeqCst);
                let chunks = funding_complete(rows);
                assert_eq!(ALLOCS.load(SeqCst) - before, usize::from(len > 0));
                assert_eq!(chunks.len(), usize::from(len > 0));
                if len == 0 {
                    assert_eq!(FREED[1].load(SeqCst), usize::from(cap > 0));
                } else {
                    let retained = chunks.front().unwrap();
                    assert_eq!(retained.as_ptr(), pointer);
                    assert_eq!(retained.capacity(), cap);
                    assert_eq!(retained.len(), len);
                    assert_eq!(FREED[0].load(SeqCst), 0);
                    assert_eq!(FREED[1].load(SeqCst), 0);
                    for (i, row) in retained.iter().enumerate() {
                        assert_eq!(row.user, [i as u8; 20]);
                        assert_eq!(row.total, i as i64);
                        assert_eq!(row.summary, [i as u64; 6]);
                        assert_eq!(row.records.len(), nested);
                        for (j, r) in row.records.iter().enumerate() {
                            assert_eq!(r.words, [j as u64; 5]);
                            assert_eq!(r.user, row.user);
                            assert_eq!(r.time, [1, 2, 3]);
                        }
                    }
                    // Rust 1.95 node value is first; pin the observed 40-byte shape.
                    WATCH[2].store(retained as *const Vec<Row> as usize, SeqCst);
                }
                drop(chunks);
                if len > 0 {
                    assert_eq!(FREED[0].load(SeqCst), 1);
                    assert_eq!(FREED[1].load(SeqCst), 2);
                    assert_eq!(FREED[2].load(SeqCst), 3);
                }
                for a in &WATCH {
                    a.store(0, SeqCst);
                }
                cases += 1;
            }
        }
    }
    println!("{cases} ownership cases passed");
}
