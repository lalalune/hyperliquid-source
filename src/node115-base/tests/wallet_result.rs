use node115_base::wallet_result::{Context, Fields, Rejection, Slot, checked_result};
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};

struct Cleanup<'a>(&'a Cell<u16>, Rejection);
impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        assert_eq!(self.0.replace(self.1 as u16), 0);
    }
}

#[test]
fn ordered_exits_and_all_flag_patterns() {
    // The conditions and tags come from the four immediate loads and branches
    // of the #115 caller at 0x43d0cc0. Use distinct high bits for both words.
    let number = 7u64;
    let input = Fields {
        marker: 0xf1,
        number: &number,
    };
    for flags in 0..=u8::MAX {
        for expected in [0xf1, 0x71] {
            for word in [number, number ^ (1 << 63)] {
                for first in [0, 1 << 63] {
                    let ctx = Context {
                        first,
                        reserved: u64::MAX,
                        number: word,
                        flags,
                    };
                    let mut slot = Slot {
                        present: 9,
                        payload: [0xdd; 32],
                    };
                    let tag = Cell::new(0);
                    let calls = Cell::new(0);
                    let value = std::array::from_fn(|i| i as u8);
                    checked_result(
                        &mut slot,
                        input,
                        expected,
                        &ctx,
                        || {
                            assert_eq!(calls.replace(1), 0);
                            Ok::<_, ()>(value)
                        },
                        |payload, data| {
                            assert_eq!(calls.replace(2), 1);
                            *payload = *data;
                        },
                        |why| Cleanup(&tag, why),
                    );
                    let expected_tag = match (expected, flags % 2, word, first) {
                        (0x71, _, _, _) => 0x93,
                        (_, 1, _, _) => 0x15,
                        (_, _, 7, 0) => 0,
                        (_, _, 7, _) => 0x90,
                        _ => 0x60,
                    };
                    assert_eq!(tag.get(), expected_tag);
                    if expected_tag == 0 {
                        assert_eq!((calls.get(), slot.present, slot.payload), (2, 1, value));
                    } else {
                        assert_eq!(
                            (calls.get(), slot.present, slot.payload),
                            (0, 0, [0xdd; 32])
                        );
                    }
                }
            }
        }
    }
}

const OK: Context = Context {
    first: 0,
    reserved: 1,
    number: u64::MAX,
    flags: 0xfe,
};
const FIELDS: Fields<'static> = Fields {
    marker: 0,
    number: &u64::MAX,
};

#[test]
fn failed_preparation_drops_the_error_without_publishing() {
    #[derive(Debug)]
    struct Error<'a>(&'a Cell<u32>);
    impl Drop for Error<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1)
        }
    }
    let drops = Cell::new(0);
    let mut out = Slot {
        present: 9,
        payload: 3,
    };
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        checked_result(
            &mut out,
            FIELDS,
            0,
            &OK,
            || Err(Error(&drops)),
            |_, _| panic!("unexpected write"),
            |_| panic!("unexpected rejection"),
        );
    }));
    assert!(unwound.is_err());
    assert_eq!((drops.get(), out.present, out.payload), (1, 9, 3));
}

#[test]
fn writer_must_return_before_the_success_store() {
    let mut out = Slot {
        present: 0,
        payload: 3,
    };
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        checked_result(
            &mut out,
            FIELDS,
            0,
            &OK,
            || Ok::<_, ()>([7; 32]),
            |slot, data| {
                *slot = data[31];
                panic!("writer stopped")
            },
            |_| panic!("unexpected rejection"),
        );
    }));
    assert!(unwound.is_err());
    assert_eq!((out.present, out.payload), (0, 7));
}

#[test]
fn rejection_cleanup_runs_after_the_zero_store() {
    struct PanicOnDrop;
    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            panic!("cleanup stopped")
        }
    }
    let mut out = Slot {
        present: 1,
        payload: 9,
    };
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        checked_result(
            &mut out,
            FIELDS,
            1,
            &OK,
            || Ok::<_, ()>([7; 32]),
            |_, _| panic!("unexpected write"),
            |_| PanicOnDrop,
        );
    }));
    assert!(unwound.is_err());
    assert_eq!((out.present, out.payload), (0, 9));
}
