//! Position types, and stand-ins for the functions that the target calls
//! through slots. The stand-ins are never compared.
use std::cell::Cell;
use std::hint::black_box;
use std::num::NonZeroU32;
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
#[repr(u8)]
pub enum Summary {
    Cross(Figures),
    /// The isolated balance and the requirement follow the figures.
    Isolated(Figures, i64, u64),
}

pub struct Store(pub u64);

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

/// 0x448b800. The stand-in knows the initial requirement only.
#[inline(never)]
pub fn summary(
    position: &Position,
    mark: u64,
    requirement: Requirement,
    cap: u8,
    store: &Store,
) -> Summary {
    black_box((requirement, cap, store));
    let signed = if (mark as i64) < 0 {
        None
    } else {
        (mark as i64).checked_mul(position.size)
    }
    .unwrap();
    let notional = signed.unsigned_abs();
    let Leverage { by, raw_usd: balance, .. } = position.leverage;
    if position.leverage.is_cross() {
        Summary::Cross(Figures { value: signed, required: notional / u64::from(by.get()), notional })
    } else {
        let value = signed.checked_add(balance).unwrap_or_else(|| {
            event(0, Location::caller());
            signed.saturating_add(balance)
        });
        Summary::Isolated(Figures { value, required: value.max(0) as u64, notional }, balance, notional / u64::from(by.get()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn non_one_mode_is_classified_as_cross_in_leverage_and_summary() {
        let p = pos(2, 4, 100, -8);
        assert!(p.leverage.is_cross());
        match summary(&p, 10, Requirement::Initial, 0, &Store(0)) {
            Summary::Cross(f) => {
                assert_eq!(f.value, -80);
                assert_eq!(f.required, 20);
                assert_eq!(f.notional, 80);
            }
            Summary::Isolated(..) => panic!("expected mode != 1 to be cross"),
        }

        let iso = pos(1, 4, 100, -8);
        assert!(!iso.leverage.is_cross());
        match summary(&iso, 10, Requirement::Initial, 0, &Store(0)) {
            Summary::Isolated(f, bal, req) => {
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
        match summary(&high, 1, Requirement::Initial, 0, &Store(0)) {
            Summary::Isolated(f, bal, _) => {
                assert_eq!(f.value, i64::MAX);
                assert_eq!(f.required, i64::MAX as u64);
                assert_eq!(bal, 1);
            }
            Summary::Cross(..) => panic!("expected isolated"),
        }
        assert_eq!(EVENTS.get(), before + 1);

        let low = pos(1, 1, -1, i64::MIN);
        match summary(&low, 1, Requirement::Initial, 0, &Store(0)) {
            Summary::Isolated(f, bal, _) => {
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
        let _ = summary(&p, u64::MAX, Requirement::Initial, 0, &Store(0));
    }
}
