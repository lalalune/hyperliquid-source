#[allow(dead_code)]
#[path = "../../../../src/node115-u256-decimal-scale/src/lib.rs"]
mod scale;
use scale::{DatedRow, ScaledRow};
use std::{collections::VecDeque, panic::AssertUnwindSafe};

fn main() {
    std::panic::set_hook(Box::new(|info| {
        let loc = info.location().unwrap();
        assert!(
            loc.file()
                .ends_with("library/alloc/src/collections/vec_deque/mod.rs")
        );
        assert_eq!((loc.line(), loc.column()), (2431, 9));
    }));
    let value = DatedRow {
        date: -1,
        row: ScaledRow {
            amount: u64::MAX,
            forwarded: 1,
            adjusted: 2,
            flag: 1,
        },
    };
    let insert: fn(&mut VecDeque<DatedRow>, usize, DatedRow) = VecDeque::insert;
    for n in 0..64 {
        let mut ring = VecDeque::with_capacity(n);
        for i in 0..n {
            ring.push_back(DatedRow {
                date: i as i32,
                ..value
            });
        }
        for at in [n + 1, usize::MAX] {
            let snapshot = ring.clone();
            let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
                std::hint::black_box(insert)(&mut ring, at, value)
            }));
            let error = result.unwrap_err();
            assert_eq!(error.downcast_ref::<&str>(), Some(&"index out of bounds"));
            assert_eq!(ring, snapshot);
            assert_eq!(ring.capacity(), n);
        }
        std::hint::black_box(insert)(&mut ring, n, value);
        assert_eq!(ring[n], value);
    }
    println!(
        "128 rejected, message and location matched, length/content/capacity unchanged; 64 end insertions accepted"
    );
}
