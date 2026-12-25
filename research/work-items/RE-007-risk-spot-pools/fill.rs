//! RE-007 #3916, node #115 0x3d4e560. Static comparison harness.
use std::num::NonZeroU64;
#[repr(u16, align(16))]
#[derive(Debug)]
// Only Addition is observed. Other arms model layout and drop requirements.
pub enum RiskError {
    Addition = 0xc3,
    Other(String, String, String, String, u64) = 0x101,
    Nested(Box<Self>) = 0x100,
}
#[repr(C)]
pub struct Asset {
    pad: [u8; 24],
    lot: u8,
    wei: u8,
}
#[repr(C)]
pub struct Token {
    pad: [u64; 6],
    asset: Asset,
    tail: [u8; 270],
}
#[repr(C)]
pub struct Meta {
    pad: [u64; 3],
    tokens: Vec<Token>,
}
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct Referral {
    tag: u64,
    amount: u64,
}
#[repr(C)]
#[derive(Default)]
pub struct Fees {
    referral: Referral,
    skip: [u64; 3],
    builder: i64,
    address: [u8; 16],
    payment: u64,
    gap: [u64; 3],
    fee: u64,
    rebate: u64,
    trial: u64,
}
#[inline(never)]
fn scale(asset: &Asset) -> u64 {
    fn checked(a: &Asset) -> Option<u64> {
        10_u64.checked_pow(a.wei.checked_sub(a.lot)?.into())
    }
    checked(asset).unwrap()
}
#[derive(Default)]
#[repr(C)]
pub struct Pools {
    fees: [u64; 2],
    rebates: [u64; 2],
}
#[repr(usize)]
#[derive(Clone, Copy)]
enum Slot {
    BaseFee = 0,
    QuoteFee = 8,
    BaseRebate = 16,
    QuoteRebate = 24,
}
impl Pools {
    fn field(&mut self, slot: Slot) -> &mut u64 {
        // SAFETY: repr(C) leaves no gaps in these two arrays. Each
        // Slot designates one aligned u64 inside this exclusive borrow.
        unsafe { &mut *(self as *mut Self).byte_add(slot as usize).cast::<u64>() }
    }
}
fn extra(ask: bool) -> Slot {
    if ask {
        Slot::QuoteRebate
    } else {
        Slot::BaseRebate
    }
}
fn main() {
    std::hint::black_box((
        accumulate
            as fn(&mut Pools, &usize, bool, NonZeroU64, &Fees, &Meta) -> (Option<u64>, Option<u64>),
        scale as fn(&Asset) -> u64,
    ));
}
#[inline(always)]
#[track_caller]
fn add(dst: &mut u64, amount: u64) {
    *dst = match dst.checked_add(amount) {
        Some(v) => v,
        None => Err(RiskError::Addition).unwrap(),
    };
}
impl Meta {
    #[inline(always)]
    fn token(&self, index: usize) -> &Token {
        self.tokens.get(index).unwrap()
    }
}
/// Optional narrowing stays separate from its unwrap. The target zeroes the
/// pool offset in the division block, before the high quotient word is tested.
#[inline(always)]
fn quotient(raw: u64, asset: &Asset, price: NonZeroU64) -> Option<u64> {
    let factor = scale(asset);
    u64::try_from(raw as u128 * factor as u128 / price.get() as u128).ok()
}
#[inline(always)]
fn convert(raw: u64, meta: &Meta, index: usize, price: NonZeroU64) -> u64 {
    quotient(raw, &meta.token(index).asset, price).unwrap()
}
#[no_mangle]
pub fn accumulate(
    p: &mut Pools,
    index: &usize,
    ask: bool,
    price: NonZeroU64,
    f: &Fees,
    meta: &Meta,
) -> (Option<u64>, Option<u64>) {
    let Fees {
        fee: raw_fee,
        rebate: raw_rebate,
        referral,
        trial,
        ..
    } = *f;
    let index = *index;
    let fee = if raw_fee != 0 {
        let (i, a) = if ask {
            (Slot::QuoteFee, raw_fee)
        } else {
            (Slot::BaseFee, convert(raw_fee, meta, index, price))
        };
        add(p.field(i), a);
        Some(a)
    } else {
        None
    };
    let rebate = if raw_rebate != 0 {
        let (i, a) = if ask {
            (Slot::BaseRebate, convert(raw_rebate, meta, index, price))
        } else {
            (Slot::QuoteRebate, raw_rebate)
        };
        add(p.field(i), a);
        Some(a)
    } else {
        None
    };
    if referral.tag & 1 != 0 {
        add(p.field(extra(ask)), referral.amount)
    }
    if f.builder != i64::MIN {
        add(p.field(extra(ask)), f.payment)
    }
    if trial != 0 {
        add(p.field(extra(ask)), trial)
    }
    (fee, rebate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};
    use std::panic::{catch_unwind, AssertUnwindSafe};

    fn meta(lot: u8, wei: u8) -> Meta {
        Meta {
            pad: [0; 3],
            tokens: vec![Token {
                pad: [0; 6],
                asset: Asset {
                    pad: [0; 24],
                    lot,
                    wei,
                },
                tail: [0; 270],
            }],
        }
    }
    fn run(p: &mut Pools, ask: bool, price: u64, f: &Fees, m: &Meta) -> (Option<u64>, Option<u64>) {
        accumulate(p, &0, ask, NonZeroU64::new(price).unwrap(), f, m)
    }
    #[test]
    fn layout() {
        assert_eq!((size_of::<RiskError>(), align_of::<RiskError>()), (112, 16));
        assert_eq!(size_of::<Token>(), 344);
        assert_eq!(offset_of!(Token, asset) + offset_of!(Asset, wei), 0x49);
        assert_eq!(offset_of!(Meta, tokens), 24);
        assert_eq!(
            [
                offset_of!(Fees, builder),
                offset_of!(Fees, payment),
                offset_of!(Fees, fee),
                offset_of!(Fees, rebate),
                offset_of!(Fees, trial)
            ],
            [40, 64, 96, 104, 112]
        );
        let mut p = Pools::default();
        for (i, s) in [
            Slot::BaseFee,
            Slot::QuoteFee,
            Slot::BaseRebate,
            Slot::QuoteRebate,
        ]
        .into_iter()
        .enumerate()
        {
            *p.field(s) = i as u64 + 1;
        }
        assert_eq!((p.fees, p.rebates), ([1, 2], [3, 4]));
    }
    #[test]
    fn directions() {
        let mut p = Pools::default();
        let f = Fees {
            fee: 7,
            rebate: 2,
            trial: 5,
            referral: Referral { tag: 1, amount: 3 },
            payment: 11,
            ..Fees::default()
        };
        assert_eq!(run(&mut p, false, 3, &f, &meta(2, 3)), (Some(23), Some(2)));
        assert_eq!((p.fees, p.rebates), ([23, 0], [19, 2]));
        assert_eq!(run(&mut p, true, 3, &f, &meta(2, 3)), (Some(7), Some(6)));
        assert_eq!((p.fees, p.rebates), ([23, 7], [25, 21]));
    }
    #[test]
    fn flags_and_sentinels() {
        let mut p = Pools::default();
        let mut f = Fees {
            builder: i64::MIN,
            referral: Referral { tag: 2, amount: 12 },
            payment: 15,
            ..Fees::default()
        };
        let empty = Meta {
            pad: [0; 3],
            tokens: vec![],
        };
        assert_eq!(run(&mut p, false, 1, &f, &empty), (None, None));
        assert_eq!(p.rebates, [0; 2]);
        f.fee = 1;
        assert_eq!(run(&mut p, false, 2, &f, &meta(1, 1)), (Some(0), None));
        f.builder = i64::MIN + 1;
        assert_eq!(run(&mut p, true, 1, &f, &empty), (Some(1), None));
        assert_eq!(p.rebates, [0, 15]);
        assert!(catch_unwind(AssertUnwindSafe(|| run(&mut p, false, 1, &f, &empty))).is_err());
    }
    #[test]
    fn conversion_bounds() {
        let f = Fees {
            fee: u64::MAX,
            ..Fees::default()
        };
        let mut p = Pools::default();
        for (lot, wei) in [(1, 0), (0, 20), (0, 1)] {
            assert!(catch_unwind(AssertUnwindSafe(|| run(
                &mut p,
                false,
                1,
                &f,
                &meta(lot, wei)
            )))
            .is_err());
            assert_eq!(p.fees, [0, 0]);
        }
        assert_eq!(
            run(&mut p, false, 10u64.pow(19), &f, &meta(0, 19)),
            (Some(u64::MAX), None)
        );
    }
    #[test]
    fn carry_preserves_prior_stores() {
        let f = Fees {
            fee: 1,
            rebate: 1,
            trial: 1,
            referral: Referral { tag: 1, amount: 1 },
            payment: 1,
            ..Fees::default()
        };
        for ask in [false, true] {
            let a = ask as usize;
            for step in 0..5 {
                let mut p = Pools::default();
                match step {
                    0 => p.fees[a] = u64::MAX,
                    1 => p.rebates[1 - a] = u64::MAX,
                    _ => p.rebates[a] = u64::MAX - (step - 2),
                }
                let panic = catch_unwind(AssertUnwindSafe(|| run(&mut p, ask, 1, &f, &meta(0, 0))))
                    .unwrap_err();
                assert!(panic.downcast_ref::<String>().unwrap().contains("Addition"));
                assert_eq!(p.fees[a], if step == 0 { u64::MAX } else { 1 });
                assert_eq!(
                    p.rebates[1 - a],
                    match step {
                        0 => 0,
                        1 => u64::MAX,
                        _ => 1,
                    }
                );
                assert_eq!(p.rebates[a], if step < 2 { 0 } else { u64::MAX });
            }
        }
    }
}
