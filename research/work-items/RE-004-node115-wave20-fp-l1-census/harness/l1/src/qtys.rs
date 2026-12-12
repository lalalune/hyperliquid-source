//! `l1/src/qtys` saturating-with-alert quantity arithmetic (macro-generated in node #115,
//! e.g. `l1/src/qtys/impl_ntl.rs:682`).
use std::ops::Add;

/// Overflow kinds passed to the alert sink (`Add` = 0).
#[repr(u8)]
#[derive(Clone, Copy)]
pub enum QtyOp {
    Add = 0,
    Sub = 1,
    Mul = 2,
    Div = 3,
    Other = 4,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Ntl(pub u64);

impl Add for Ntl {
    type Output = Ntl;
    #[inline]
    fn add(self, rhs: Ntl) -> Ntl {
        match self.0.checked_add(rhs.0) {
            Some(v) => Ntl(v),
            None => {
                hl_w20_fpl1_ext::qty_alert(QtyOp::Add as u8);
                Ntl(self.0.saturating_add(rhs.0))
            }
        }
    }
}

/// Signed NTL quantity with alerting saturating subtraction (impl_ntl.rs:70).
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct SNtl(pub i64);

impl std::ops::Sub for SNtl {
    type Output = SNtl;
    #[inline]
    fn sub(self, rhs: SNtl) -> SNtl {
        match self.0.checked_sub(rhs.0) {
            Some(v) => SNtl(v),
            None => {
                hl_w20_fpl1_ext::qty_alert(QtyOp::Add as u8);
                SNtl(self.0.saturating_sub(rhs.0))
            }
        }
    }
}
