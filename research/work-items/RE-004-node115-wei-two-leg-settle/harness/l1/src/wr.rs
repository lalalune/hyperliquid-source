//! Two-leg Wei settle routine reconstructed from node 115 FDEs 0x2c619b0 and 0x55debb0.
use std::hint::black_box;
use crate::Address;
use crate::qtys::{Wei, Quote, Px, Sz};

/// 16-byte leg (8-byte tag + Wei); the routine builds tag 2 then tag 1.
pub enum Leg { A(Wei), B(Wei), C(Wei) }
/// Request passed by reference to the quote callee. Layout observed: leg @0, b @0x10, c @0x18,
/// a @0x20, user @0x28 (20 B), flag @0x3c; stores issued in declaration order user, a, leg, flag, b, c.
pub struct Req<'a> { pub user: Address, pub a: u64, pub leg: Leg, pub flag: bool, pub b: &'a Px, pub c: &'a Sz }
pub struct Eng { pub pad: [u64; 4] }
impl Eng {
    #[inline(never)]
    fn calc(&self, req: &Req<'_>) -> Option<Quote> {
        black_box((self, req));
        black_box(matches!(req.leg, Leg::A(_)));
        black_box(None::<Quote>)
    }
    #[inline(never)]
    pub fn settle(&self, user: &Address, a: u64, amount: Wei, flag: bool, b: &Px, c: &Sz) -> Wei {
        let Some(q) = self.calc(&Req { user: *user, a, leg: Leg::C(amount), flag, b, c }) else { return amount };
        let mut rem = amount;
        rem -= Wei(q.filled(b, c));
        if rem == Wei(0) { return Wei(0); }
        let Some(q) = self.calc(&Req { user: *user, a, leg: Leg::B(rem), flag, b, c }) else { return rem };
        rem -= Wei(q.filled(b, c));
        rem
    }
}

pub fn anchor_wr(e: &Eng) {
    let u = black_box(Address([0; 20]));
    black_box(e.settle(&u, black_box(1), black_box(Wei(2)), black_box(true), &Px(3), &Sz(4)));
}
