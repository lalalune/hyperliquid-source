//! Position summary for node #115. Event reporting remains a local counter.
use clearinghouse::margin_resolver::resolve;
pub use clearinghouse::margin_resolver::Store;
use clearinghouse::position_summary::{backstop, maintenance};
use std::cell::Cell;
use std::hint::black_box;
use std::num::{NonZeroU32, NonZeroU8};
use std::panic::Location;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Leverage {
    pub mode: u32,
    pub by: NonZeroU32,
    pub raw_usd: i64,
}

impl Leverage {
    #[inline]
    pub fn is_cross(&self) -> bool {
        self.mode != 1
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Position {
    pub leverage: Leverage,
    pub size: i64,
    pub words: [u64; 5],
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Requirement {
    Zero,
    Initial,
    Maintenance,
    Backstop,
    Capped,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Figures {
    pub value: i64,
    pub required: u64,
    pub notional: u64,
}

#[derive(Clone, Copy)]
// As in clearinghouse::position_summary, reduced alignment keeps both
// trailing words after the common figures on rustc 1.95.0.
#[repr(C, packed(4))]
pub struct Details {
    pub balance: i64,
    pub requirement: u64,
}

#[derive(Clone, Copy)]
pub enum Summary {
    Cross(Figures),
    /// The isolated balance and the requirement follow the figures.
    Isolated(Details, Figures),
}

thread_local! {
    /// How many saturation events were reported.
    pub static EVENTS: Cell<u64> = const { Cell::new(0) };
}

/// 0x4524e40, the saturation event.
#[inline(never)]
pub fn event(code: u64, location: &'static Location<'static>) {
    black_box((code, location));
    EVENTS.set(EVENTS.get() + 1);
}

/// 0x448b800. Table-based modes require a covering row for the notional.
/// Only the capped mode reads the nonzero cap.
#[inline(never)]
pub fn summary(
    position: &Position,
    mark: u64,
    requirement: Requirement,
    cap: NonZeroU8,
    store: &Store,
) -> Summary {
    let signed = if (mark as i64) < 0 {
        None
    } else {
        (mark as i64).checked_mul(position.size)
    }
    .unwrap();
    let notional = signed.unsigned_abs();
    // The low word at +56 selects a table on Linux x86-64.
    let required = match requirement {
        Requirement::Zero => 0,
        Requirement::Initial => notional / u64::from(position.leverage.by.get()),
        Requirement::Maintenance => {
            maintenance(&resolve(store, position.words[4] as u32), notional)
        }
        Requirement::Backstop => backstop(&resolve(store, position.words[4] as u32), notional),
        Requirement::Capped => {
            notional / u64::from(position.leverage.by.get().min(u32::from(cap.get())))
        }
    };
    if position.leverage.is_cross() {
        Summary::Cross(Figures {
            value: signed,
            required,
            notional,
        })
    } else {
        let balance = position.leverage.raw_usd;
        let value = signed.checked_add(balance).unwrap_or_else(|| {
            event(0, Location::caller());
            signed.saturating_add(balance)
        });
        Summary::Isolated(
            Details {
                balance,
                requirement: required,
            },
            Figures {
                value,
                required: value.max(0) as u64,
                notional,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        Store {
            prefix: [0; 6],
            custom: clearinghouse::margin_resolver::CustomTables::Tree(Default::default()),
            unknown: 0,
            default_metadata: 0,
        }
    }

    fn pos(mode: u32, lev: u32, raw_usd: i64, size: i64) -> Position {
        Position {
            leverage: Leverage {
                mode,
                by: NonZeroU32::new(lev).unwrap(),
                raw_usd,
            },
            size,
            words: [0; 5],
        }
    }

    #[test]
    fn five_modes_keep_isolated_requirement_separate_from_account_value() {
        use Requirement::*;
        let mut p = pos(0, 8, 150, -3);
        p.words[4] = (17 << 32) | 5;
        let tables = store();
        for (kind, expected) in [
            (Zero, 0),
            (Initial, 15),
            (Maintenance, 12),
            (Backstop, 8),
            (Capped, 41),
        ] {
            let cap = NonZeroU8::new(3).unwrap();
            p.leverage.mode = 0;
            let Summary::Cross(f) = summary(&p, 41, kind, cap, &tables) else {
                panic!()
            };
            assert_eq!((f.value, f.required, f.notional), (-123, expected, 123));
            p.leverage.mode = 1;
            let Summary::Isolated(
                Details {
                    balance,
                    requirement,
                },
                f,
            ) = summary(&p, 41, kind, cap, &tables)
            else {
                panic!()
            };
            assert_eq!((f.value, f.required, f.notional), (27, 27, 123));
            assert_eq!((balance, requirement), (150, expected));
        }
    }

    #[test]
    fn cap_uses_smaller_divisor_on_both_sides_of_u32_limit() {
        let mut p = pos(0, 4, 0, 1);
        p.words[4] = u64::MAX; // Non-table modes must not resolve this ID.
        for n in [u32::MAX as u64, 1 << 32] {
            for (cap, divisor) in [(3, 3), (4, 4), (5, 4)] {
                let Summary::Cross(f) = summary(
                    &p,
                    n,
                    Requirement::Capped,
                    NonZeroU8::new(cap).unwrap(),
                    &store(),
                ) else {
                    panic!()
                };
                assert_eq!(f.required, n / divisor);
            }
        }
    }

    #[test]
    fn non_one_mode_is_classified_as_cross_in_leverage_and_summary() {
        let p = pos(2, 4, 100, -8);
        assert!(p.leverage.is_cross());
        match summary(&p, 10, Requirement::Initial, NonZeroU8::MIN, &store()) {
            Summary::Cross(f) => {
                assert_eq!(f.value, -80);
                assert_eq!(f.required, 20);
                assert_eq!(f.notional, 80);
            }
            Summary::Isolated(..) => panic!("expected mode != 1 to be cross"),
        }

        let iso = pos(1, 4, 100, -8);
        assert!(!iso.leverage.is_cross());
        match summary(&iso, 10, Requirement::Initial, NonZeroU8::MIN, &store()) {
            Summary::Isolated(
                Details {
                    balance: bal,
                    requirement: req,
                },
                f,
            ) => {
                assert_eq!(f.value, 20);
                assert_eq!(f.required, 20);
                assert_eq!(f.notional, 80);
                assert_eq!(bal, 100);
                assert_eq!(req, 20);
            }
            Summary::Cross(..) => panic!("expected mode == 1 to be isolated"),
        }
    }

    #[test]
    fn isolated_balance_addition_saturates_and_reports_event() {
        let before = EVENTS.get();
        let high = pos(1, 1, 1, i64::MAX);
        match summary(&high, 1, Requirement::Initial, NonZeroU8::MIN, &store()) {
            Summary::Isolated(Details { balance: bal, .. }, f) => {
                assert_eq!(f.value, i64::MAX);
                assert_eq!(f.required, i64::MAX as u64);
                assert_eq!(bal, 1);
            }
            Summary::Cross(..) => panic!("expected isolated"),
        }
        assert_eq!(EVENTS.get(), before + 1);

        let low = pos(1, 1, -1, i64::MIN);
        match summary(&low, 1, Requirement::Initial, NonZeroU8::MIN, &store()) {
            Summary::Isolated(Details { balance: bal, .. }, f) => {
                assert_eq!(f.value, i64::MIN);
                assert_eq!(f.required, 0);
                assert_eq!(bal, -1);
            }
            Summary::Cross(..) => panic!("expected isolated"),
        }
        assert_eq!(EVENTS.get(), before + 2);
    }

    #[test]
    #[should_panic]
    fn mark_exceeding_i64_max_does_not_silently_wrap_negative() {
        let p = pos(0, 2, 0, 10);
        let _ = summary(&p, u64::MAX, Requirement::Initial, NonZeroU8::MIN, &store());
    }
}
