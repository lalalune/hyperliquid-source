//! RE-010 #3924. Adapted from the MIT RE-010-i3919-exchange-spot-pair probe.
//! The anchor is a layout witness inside each continuation, not a recovered book type.
#[path = "../RE-010-i3919-exchange-spot-pair/err.rs"]
mod err;
use err::L1Err;
type Outcome = Result<u64, L1Err>;
type Decimal = [u32; 4];
type Address = [u8; 20];
#[repr(C)]
pub struct Exchange<const N: usize> {
    pad: [u8; 0xb8],
    count: u64,
    rest: [u8; N],
    anchor: u64,
}
// Object-only boundaries. The test build supplies local implementations.
#[cfg(not(test))]
extern "Rust" {
    fn convert(bits: &mut [u32; 3], exp: i32, p: bool, d: bool, r: bool) -> Option<Decimal>;
    fn publish(ex: &mut u64, user: &Address, pair: [u64; 2], unit: &Decimal) -> Outcome;
}
#[inline(never)]
fn decimal(bits: &mut [u32; 3], exp: i32, p: bool, d: bool, r: bool) -> Option<Decimal> {
    unsafe { convert(bits, exp, p, d, r) }
}
#[inline(never)]
fn apply<const N: usize>(
    ex: &mut Exchange<N>,
    user: &Address,
    pair: [u64; 2],
    unit: &Decimal,
) -> Outcome {
    unsafe { publish(&mut ex.anchor, user, pair, unit) }
}
#[inline(always)]
fn register<const N: usize>(ex: &mut Exchange<N>, user: &Address, pair: &[u64; 2]) -> Outcome {
    let [base, quote] = *pair;
    if base >= ex.count {
        return Err(L1Err::Token(base));
    }
    if base == 0 {
        return Err(L1Err::Msg("cannot use USDC as base token"));
    }
    if quote >= ex.count {
        return Err(L1Err::Token(quote));
    }
    let pair = [base, quote];
    let unit = unit()?;
    apply(ex, user, pair, &unit)
}
#[no_mangle]
pub fn central(e: &mut Exchange<{ 0x3a80 - 0xc0 }>, u: &Address, p: &[u64; 2]) -> Outcome {
    register(e, u, p)
}
#[no_mangle]
pub fn compact(e: &mut Exchange<{ 0x3ad8 - 0xc0 }>, u: &Address, p: &[u64; 2]) -> Outcome {
    register(e, u, p)
}
#[no_mangle]
pub fn extended(e: &mut Exchange<{ 0x4648 - 0xc0 }>, u: &Address, p: &[u64; 2]) -> Outcome {
    register(e, u, p)
}
// Keep the full conversion signature available for nonconstant inputs.
pub fn from_parts(bits: &mut [u32; 3], exp: i32, p: bool, d: bool, r: bool) -> Option<Decimal> {
    decimal(bits, exp, p, d, r)
}
#[inline(always)]
fn unit() -> Result<Decimal, L1Err> {
    Ok(checked()?)
}
// Observe the option before constructing the eager error. The debug build
// checks that conversion into Result preserves success and failure.
#[inline(always)]
fn checked() -> Result<Decimal, L1Err> {
    let value = one();
    let present = value.is_some();
    let result = value.ok_or(L1Err::Conversion);
    debug_assert_eq!(present, result.is_ok());
    result
}

// 1.0 represented as a binary64 significand and exponent.
#[inline(always)]
fn one() -> Option<Decimal> {
    decimal(&mut [0, 1 << 20, 0], -52, true, true, true)
}

#[cfg(test)]
use tests::{convert, publish};

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    thread_local! {
       static FAIL: Cell<bool> = const { Cell::new(false) };
       static CALLS: Cell<usize> = const { Cell::new(0) };
    }
    pub(super) unsafe fn convert(
        bits: &mut [u32; 3],
        exp: i32,
        p: bool,
        d: bool,
        r: bool,
    ) -> Option<Decimal> {
        assert_eq!(
            (*bits, exp, p, d, r),
            ([0, 0x10_0000, 0], -52, true, true, true)
        );
        CALLS.set(CALLS.get() + 1);
        (!FAIL.get()).then_some([0, 0, 1, 0])
    }
    pub(super) unsafe fn publish(
        anchor: &mut u64,
        user: &Address,
        pair: [u64; 2],
        unit: &Decimal,
    ) -> Outcome {
        assert_eq!(*user, [7; 20]);
        assert_eq!(*unit, [0, 0, 1, 0]);
        *anchor += 1;
        match pair {
            [2, 0] => Ok(u64::MAX),
            [1, 1] => Err(L1Err::Rejected),
            _ => panic!("unexpected pair"),
        }
    }
    fn cases<const N: usize>(entry: fn(&mut Exchange<N>, &Address, &[u64; 2]) -> Outcome) {
        let mut e = Exchange {
            pad: [0; 0xb8],
            count: 0,
            rest: [0; N],
            anchor: 0,
        };
        let u = [7; 20];
        CALLS.set(0);
        assert!(matches!(entry(&mut e, &u, &[0, 0]), Err(L1Err::Token(0))));
        e.count = 3;
        assert!(matches!(
            entry(&mut e, &u, &[0, 3]),
            Err(L1Err::Msg("cannot use USDC as base token"))
        ));
        assert!(matches!(entry(&mut e, &u, &[3, 4]), Err(L1Err::Token(3))));
        assert!(matches!(
            entry(&mut e, &u, &[2, u64::MAX]),
            Err(L1Err::Token(u64::MAX))
        ));
        assert_eq!(CALLS.get(), 0);
        FAIL.set(true);
        assert!(matches!(entry(&mut e, &u, &[2, 0]), Err(L1Err::Conversion)));
        assert_eq!(e.anchor, 0);
        FAIL.set(false);
        assert_eq!(entry(&mut e, &u, &[2, 0]).unwrap(), u64::MAX);
        assert!(matches!(entry(&mut e, &u, &[1, 1]), Err(L1Err::Rejected)));
        assert_eq!((CALLS.get(), e.anchor), (3, 2));
    }
    #[test]
    fn central_pair() {
        cases(central)
    }
    #[test]
    fn compact_pair() {
        cases(compact)
    }
    #[test]
    fn extended_pair() {
        cases(extended)
    }
}
