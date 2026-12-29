#![forbid(unsafe_code)]
//! Stand-in base crate for node #115 GOT-reached helpers (`Reject::fmt` and `report`).
//! Placed in a lower crate so rustc routes calls through the GOT as in node #115. MIT.

#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    A0, A1, Text(String), A3, A4, A5, A6, A7, A8, A9, A10, A11, A12, A13, A14, A15, A16, A17, A18,
    A19, A20, A21, A22, A23, A24, A25, A26,
}

impl std::fmt::Display for Reject {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Reject::Text(s) => f.write_str(s),
            Reject::A0 => f.write_str("zero"),
            Reject::A3 => f.write_str("three"),
            _ => f.write_str("other"),
        }
    }
}

/// Stand-in for node #115 arithmetic/overflow reporter (`0x4524e40`).
#[cold]
#[inline(never)]
#[track_caller]
pub fn report(kind: u8) {
    if std::hint::black_box(kind) == 9 {
        panic!("{}", std::panic::Location::caller());
    }
}
