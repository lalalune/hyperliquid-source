// Independent MIT fixtures. Only this compiled source is executed.
mod recovery;
use recovery::{funding_finish, Record, Row};
extern "C" {
    fn malloc(bytes: usize) -> *mut u8;
    fn free(pointer: *mut u8);
}
static mut WATCH: bool = false;
static mut FAIL_NODE: bool = false;
static mut COUNT: usize = 0;
static mut EVENTS: [(usize, usize, usize); 1024] = [(0, 0, 0); 1024];
#[no_mangle]
unsafe extern "C" fn funding_allocate(bytes: usize) -> *mut u8 {
    if FAIL_NODE && bytes == 40 {
        return std::ptr::null_mut();
    }
    let pointer = malloc(bytes.max(1));
    if WATCH {
        EVENTS[COUNT] = (1, pointer as usize, bytes);
        COUNT += 1;
    }
    pointer
}
#[no_mangle]
unsafe extern "C" fn funding_release(pointer: *mut u8, bytes: usize, flags: usize) {
    assert_eq!(flags, 0);
    if WATCH {
        EVENTS[COUNT] = (2, pointer as usize, bytes);
        COUNT += 1;
    }
    free(pointer)
}
fn main() {
    assert_eq!(std::mem::size_of::<Record>(), 72);
    assert_eq!(std::mem::size_of::<Row>(), 104);
    assert_eq!(std::mem::offset_of!(Row, records), 24);
    if std::env::args().nth(1).as_deref() == Some("oom") {
        let rows = vec![Row {
            user: [0; 20],
            records: Vec::new(),
            summary: [0; 7],
        }];
        unsafe {
            FAIL_NODE = true;
        }
        let _chunks = funding_finish(rows);
        panic!("null allocation unexpectedly returned");
    }
    let mut cases = 0;
    for len in [0, 1, 2, 7, 31] {
        for spare in [0, 1, 9] {
            for inner_len in [0, 1, 3] {
                for inner_spare in [0, 1, 5] {
                    let mut rows = Vec::with_capacity(len + spare);
                    let mut inner = Vec::new();
                    for i in 0..len {
                        let mut records = Vec::with_capacity(inner_len + inner_spare);
                        for j in 0..inner_len {
                            records.push(Record([((i as u64) << 32) | j as u64; 9]));
                        }
                        inner.push((records.as_ptr() as usize, records.capacity()));
                        rows.push(Row {
                            user: [i as u8; 20],
                            records,
                            summary: [u64::MAX - i as u64; 7],
                        });
                    }
                    let ptr = rows.as_ptr() as usize;
                    let cap = rows.capacity();
                    unsafe {
                        COUNT = 0;
                        WATCH = true;
                    }
                    let chunks = funding_finish(rows);
                    unsafe {
                        WATCH = false;
                    }
                    assert_eq!(chunks.len(), usize::from(len != 0));
                    if len == 0 {
                        unsafe {
                            assert_eq!({ COUNT }, usize::from(cap != 0));
                            if cap != 0 {
                                assert_eq!(EVENTS[0], (2, ptr, cap * 104));
                            }
                        }
                    } else {
                        let v = chunks.front().unwrap();
                        assert_eq!(
                            (v.as_ptr() as usize, v.len(), v.capacity()),
                            (ptr, len, cap)
                        );
                        for (i, row) in v.iter().enumerate() {
                            assert_eq!(row.user, [i as u8; 20]);
                            assert_eq!(row.summary, [u64::MAX - i as u64; 7]);
                            assert_eq!(
                                (row.records.as_ptr() as usize, row.records.capacity()),
                                inner[i]
                            );
                            for (j, r) in row.records.iter().enumerate() {
                                assert_eq!(r.0, [((i as u64) << 32) | j as u64; 9]);
                            }
                        }
                        let node;
                        unsafe {
                            assert_eq!({ COUNT }, 1);
                            let event = EVENTS[0];
                            assert_eq!((event.0, event.2), (1, 40));
                            node = event.1;
                            // Only initialized words of a live 40-byte node.
                            let words = std::slice::from_raw_parts(node as *const usize, 5);
                            assert_eq!(words, &[cap, ptr, len, 0, 0]);
                            COUNT = 0;
                            WATCH = true;
                        }
                        drop(chunks);
                        unsafe {
                            WATCH = false;
                            let mut n = 0;
                            for (p, c) in &inner {
                                if *c != 0 {
                                    assert_eq!(EVENTS[n], (2, *p, *c * 72));
                                    n += 1;
                                }
                            }
                            assert_eq!(EVENTS[n], (2, ptr, cap * 104));
                            n += 1;
                            assert_eq!(EVENTS[n], (2, node, 40));
                            n += 1;
                            assert_eq!({ COUNT }, n);
                        }
                    }
                    cases += 1;
                }
            }
        }
    }
    println!("{cases} allocation/ownership cases passed");
}
