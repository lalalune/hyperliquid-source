type Address = [u8; 20];
#[repr(C)]
pub struct Rec {
    tag: u64,
    quantity: i64,
    skipped: [u64; 29],
    address: Address,
    tail: [u8; 20],
}
#[repr(C)]
pub struct Pair {
    prefix: [u64; 74],
    size: u64,
}
#[cfg(not(test))]
extern "Rust" {
    #[cold]
    #[track_caller]
    fn overflow_event(code: u8);

}
#[path = "l1/src/qtys/mod.rs"]
mod qtys;
#[derive(PartialEq)]
#[repr(u64)]
enum Side {
    Positive,
    Negative,
    Zero,
}
fn side(x: i64) -> Side {
    if x > 0 {
        Side::Positive
    } else if x < 0 {
        Side::Negative
    } else {
        Side::Zero
    }
}
#[no_mangle]
pub fn convert(
    rows: &[Rec; 2],
    pair: &Pair,
    state: &mut std::collections::BTreeMap<Address, ()>,
) -> [Address; 2] {
    #[inline(always)]
    fn one(
        row: &Rec,
        pair: &Pair,
        state: &mut std::collections::BTreeMap<Address, ()>,
        subtract: bool,
    ) {
        if row.tag as u32 == 1 {
            let n = qtys::Sz(pair.size).signed();
            let x = row.quantity;
            let change = if subtract { -n } else { n };
            let y = x.checked_add(change).unwrap_or_else(|| {
                qtys::impl_sz::SignedSz::add_overflow();
                x.saturating_add(change)
            });
            if (x != 0) & (side(x) != side(y)) {
                state.insert(row.address, ());
            }
        }
    }
    one(&rows[0], pair, state, false);
    one(&rows[1], pair, state, true);
    let mut out = [[0; 20]; 2];
    for (dest, r) in out.iter_mut().zip(rows).rev() {
        *dest = r.address;
    }
    out
}

// Only the reporting call and its location argument are modeled here.
#[cfg(not(test))]
#[inline(always)]
#[track_caller]
fn report_overflow() {
    // The unresolved Rust ABI dependency must be supplied by the caller's runtime.
    unsafe { overflow_event(0) }
}

#[cfg(test)]
thread_local! { static EVENTS:std::cell::Cell<usize>=const{std::cell::Cell::new(0)}; }

#[cfg(test)]
fn report_overflow() {
    EVENTS.with(|count| count.set(count.get() + 1));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn row(tag: u64, quantity: i64, id: u8) -> Rec {
        Rec {
            tag,
            quantity,
            skipped: [0; 29],
            address: [id; 20],
            tail: [0; 20],
        }
    }

    fn run(rows: [Rec; 2], size: u64) -> BTreeMap<Address, ()> {
        let mut map = BTreeMap::new();
        let pair = Pair {
            prefix: [0; 74],
            size,
        };
        let out = convert(&rows, &pair, &mut map);
        assert_eq!(out, [rows[0].address, rows[1].address]);
        map
    }

    #[test]
    fn layout() {
        assert_eq!(std::mem::size_of::<Rec>(), 288);
        assert_eq!(std::mem::offset_of!(Rec, address), 248);
        assert_eq!(std::mem::offset_of!(Pair, size), 592);
    }

    #[test]
    fn reach_and_cross() {
        for n in [0, 9, 10, 11, i64::MAX as u64] {
            let m = run([row(1, -10, 1), row(1, 10, 2)], n);
            assert_eq!(m.len(), if n >= 10 { 2 } else { 0 });
        }
        assert!(run([row(1, 0, 1), row(1, 0, 2)], 100).is_empty());
    }

    #[test]
    fn low_dword_and_duplicates() {
        let m = run([row(1 + (1u64 << 32), -4, 7), row(2, 4, 8)], 5);
        assert_eq!(m.keys().next(), Some(&[7; 20]));
        assert_eq!(run([row(1, -4, 7), row(1, 4, 7)], 4).len(), 1);
        assert!(run([row(0, 0, 1), row(2, 1, 2)], u64::MAX).is_empty());
    }

    #[test]
    fn saturation_does_not_change_sign() {
        EVENTS.with(|n| n.set(0));
        assert!(run([row(1, i64::MAX, 1), row(1, i64::MIN, 2)], 1).is_empty());
        EVENTS.with(|n| assert_eq!(n.get(), 2));
    }

    #[test]
    #[should_panic(expected = "TryFromIntError")]
    fn size_too_large() {
        run([row(0, 1, 1), row(1, 1, 2)], 1 << 63);
    }
}
