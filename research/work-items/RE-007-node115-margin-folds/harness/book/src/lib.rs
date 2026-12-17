//! Position types, and stand-ins for the functions that the target calls
//! through slots. The stand-ins are never compared.
use std::cell::Cell;
use std::hint::black_box;
use std::num::NonZeroU32;
use std::panic::Location;

#[derive(Clone, Copy)]
pub enum Leverage {
    Cross(NonZeroU32),
    Isolated(NonZeroU32, i64),
}

impl Leverage {
    #[inline]
    pub fn is_cross(&self) -> bool {
        matches!(self, Leverage::Cross(_))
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
    let signed = mark as i64 * position.size;
    let notional = signed.unsigned_abs();
    match position.leverage {
        Leverage::Cross(by) => Summary::Cross(Figures {
            value: signed,
            required: notional / u64::from(by.get()),
            notional,
        }),
        Leverage::Isolated(by, balance) => {
            let value = signed + balance;
            let figures = Figures {
                value,
                required: value.max(0) as u64,
                notional,
            };
            Summary::Isolated(figures, balance, notional / u64::from(by.get()))
        }
    }
}
