//! `l1/src/qtys`-typed balance transfer helpers.
use std::hint::black_box;

use crate::err::L1Err;

#[repr(C)]
pub struct Ledger(pub [u64; 0x100]);

#[repr(C)]
pub struct LedgerB {
    pub head: [u8; 0x4a8],
    pub open: crate::qtys::SNtl,
    pub pad: [u8; 0x4c0 - 0x4b0],
    pub floor: u64,
}

impl LedgerB {
    #[inline(never)]
    pub fn balance(&self, user: [u8; 20]) -> u64 {
        black_box(&user);
        black_box(self as *const _ as usize) as u64
    }
    #[inline(never)]
    pub fn debit(&mut self, user: &[u8; 20], amount: u64) {
        black_box((self as *mut _ as usize, user, amount));
    }
    #[inline(never)]
    pub(crate) fn settle(&mut self, b: u64, c: u64, d: u64) {
        black_box((self as *mut _ as usize, b, c, d));
    }

    /// Debit `amount` above the floor and release the excess from the open total.
    #[inline(never)]
    pub fn release_excess_t4482830(&mut self, user: [u8; 20], amount: u64, c: u64, d: u64) -> Result<u64, L1Err> {
        let excess = amount.saturating_sub(self.floor);
        if excess == 0 {
            return Err(L1Err::NothingToMove2);
        }
        let bal = self.balance(user);
        let amt: i64 = crate::qtys::signed(amount);
        if bal < amt as u64 {
            return Err(L1Err::InsufficientBalance);
        }
        self.debit(&user, amount);
        self.settle(self.floor, c, d);
        self.open = self.open - crate::qtys::SNtl(excess as i64);
        Ok(excess)
    }
}

impl Ledger {
    /// Exported (GOT-called) balance query; body not modelled.
    #[inline(never)]
    pub fn balance(&self, user: [u8; 20]) -> u64 {
        black_box(&user);
        black_box(self as *const _ as usize) as u64
    }
    /// Exported (GOT-called) debit; body not modelled.
    #[inline(never)]
    pub fn debit(&mut self, user: &[u8; 20], amount: u64) {
        black_box((self as *mut _ as usize, user, amount));
    }
    #[inline(never)]
    pub(crate) fn credit_excess(&mut self, to: u64, excess: u64) {
        black_box((self as *mut _ as usize, to, excess));
    }
    #[inline(never)]
    pub(crate) fn settle(&mut self, b: u64, c: u64, d: u64) {
        black_box((self as *mut _ as usize, b, c, d));
    }

    /// Move `amount` from `user`, crediting the excess over `b` to `to`.
    #[inline(never)]
    pub fn move_excess_t4482740(&mut self, user: [u8; 20], to: u64, amount: u64, b: u64, c: u64, d: u64) -> Result<(), L1Err> {
        let excess = amount.saturating_sub(b);
        if excess == 0 {
            return Err(L1Err::NothingToMove);
        }
        let bal = self.balance(user);
        let amt: i64 = crate::qtys::signed(amount);
        if bal < amt as u64 {
            return Err(L1Err::InsufficientBalance);
        }
        self.debit(&user, amount);
        self.credit_excess(to, excess);
        if b != 0 {
            self.settle(b, c, d);
        }
        Ok(())
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(LedgerB::settle as fn(&mut LedgerB, u64, u64, u64));
    black_box(LedgerB::release_excess_t4482830 as fn(&mut LedgerB, [u8; 20], u64, u64, u64) -> Result<u64, L1Err>);
    black_box(Ledger::credit_excess as fn(&mut Ledger, u64, u64));
    black_box(Ledger::settle as fn(&mut Ledger, u64, u64, u64));
    black_box(Ledger::move_excess_t4482740 as fn(&mut Ledger, [u8; 20], u64, u64, u64, u64, u64) -> Result<(), L1Err>);
}
