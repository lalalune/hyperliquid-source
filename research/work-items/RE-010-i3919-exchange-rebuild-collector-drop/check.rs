#[path = "recovery.rs"]
mod recovery;
use recovery::*;
use std::mem::{offset_of, size_of, ManuallyDrop};
static mut EXPECTED: [(usize, usize); 130] = [(0, 0); 130];
static mut COUNT: usize = 0;
static mut SEEN: usize = 0;
static mut ACTIVE: bool = false;
static mut BAD: bool = false;
extern "C" {
    fn free(pointer: *mut u8);
}
#[no_mangle]
unsafe extern "C" fn funding_release(pointer: *mut u8, bytes: usize, flags: usize) {
    if ACTIVE {
        if SEEN >= COUNT || EXPECTED[SEEN] != (pointer as usize, bytes) || flags != 0 {
            BAD = true;
        }
        SEEN += 1;
    }
    free(pointer);
}
fn record() -> Record {
    Record {
        asset: 7,
        payment: -9,
        size: 3,
        rate: f64::NAN,
        notional: 90,
        user: [5; 20],
        time: [1, 2, 3],
    }
}
fn row(cap: usize, len: usize, tag: u64) -> AccountResult {
    let mut records = Vec::with_capacity(cap);
    for _ in 0..len {
        records.push(record());
    }
    AccountResult {
        user: [4; 20],
        records,
        total_payment: i64::MIN,
        largest: Largest {
            present: tag,
            asset: 7,
            absolute_notional: 90,
            user: [5; 20],
        },
    }
}
unsafe fn checked_drop(rows: Vec<AccountResult>) {
    COUNT = 0;
    SEEN = 0;
    BAD = false;
    for r in &rows {
        if r.records.capacity() != 0 {
            EXPECTED[COUNT] = (r.records.as_ptr() as usize, r.records.capacity() * 72);
            COUNT += 1;
        }
    }
    if rows.capacity() != 0 {
        EXPECTED[COUNT] = (rows.as_ptr() as usize, rows.capacity() * 104);
        COUNT += 1;
    }
    let mut rows = ManuallyDrop::new(rows);
    ACTIVE = true;
    funding_drop(&mut *rows);
    ACTIVE = false;
    assert!(
        !BAD && SEEN == COUNT,
        "release order, pointer, size or flags mismatch"
    );
}
fn main() {
    assert_eq!(size_of::<Record>(), 72);
    assert_eq!(size_of::<AccountResult>(), 104);
    assert_eq!(offset_of!(AccountResult, records), 24);
    assert_eq!(offset_of!(AccountResult, total_payment), 48);
    assert_eq!(offset_of!(AccountResult, largest), 56);
    let mut cases = 0;
    for count in [0, 1, 2, 3, 7, 16, 64] {
        for spare in [0, 1, 8] {
            for mode in 0..6 {
                let mut rows = Vec::with_capacity(count + spare);
                for i in 0..count {
                    let cap = [0, 1, 4, 7, 16, 32][(i + mode) % 6];
                    let len = match mode % 3 {
                        0 => 0,
                        1 => cap / 2,
                        _ => cap,
                    };
                    rows.push(row(cap, len, (i % 3) as u64));
                }
                unsafe { checked_drop(rows) };
                cases += 1;
            }
        }
    }
    // Ownership moves preserve the inner allocation, with no cloning.
    let r = row(17, 3, 1);
    let pointer = r.records.as_ptr();
    let mut source = Vec::with_capacity(8);
    source.push(r);
    let mut destination = Vec::with_capacity(5);
    destination.push(source.pop().unwrap());
    assert_eq!(destination[0].records.as_ptr(), pointer);
    unsafe {
        checked_drop(source);
        checked_drop(destination);
    }
    println!("PASS {cases} allocation-shape cases + 2 move/drop cases; pointers, capacities, order, flags and layouts");
}
