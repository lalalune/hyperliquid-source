// SPDX-License-Identifier: MIT
//! Distribution of a scaled fee record, node #115 at 0x3c1ae50.
use super::*;
use hl_qtys::Wei;

#[repr(C)]
pub struct Split {
    pub numerator: u64,
    pub recipient: UserAddress,
}

#[repr(C)]
pub struct Secondary {
    pub rows: Vec<Split>,
    pub total: u64,
    pub remainder: UserAddress,
}

#[repr(C)]
pub struct Record {
    pub primary: Option<(u64, UserAddress)>,
    pub secondary: Option<Secondary>,
    pub gross: u64,
    pub rebate: u64,
    pub protocol: u64,
}

/// Wei addition into a ledger word (alert at l1/src/qtys/mod.rs:835:1 on overflow, then saturate).
#[inline(always)]
fn credit(dest: &mut u64, amount: u64) {
    let mut w = Wei(*dest);
    w += Wei(amount);
    *dest = w.0;
}

/// Wei subtraction (alert at l1/src/qtys/impl_wei.rs:6:1 on underflow, then zero).
#[inline(always)]
fn subtract(a: u64, b: u64) -> u64 {
    let mut w = Wei(a);
    w -= Wei(b);
    w.0
}

// Preserve the separate insert call on the primary recipient path.
#[inline(never)]
fn recipient_row(item: indexmap::map::Entry<'_, UserAddress, UserRow>) -> &mut UserRow {
    item.or_insert_with(UserRow::default)
}

impl IndexedLedger {
    #[inline(never)]
    pub fn distribute(&mut self, user: &UserAddress, token: u64, record: &Record) {
        let row = user_row(self.users.entry(*user));
        let cell = ensure(entry(&mut row.credits, token));
        credit(&mut cell.protocol, record.protocol);
        if let Some((amount, ref recipient)) = record.primary {
            let net = subtract(subtract(record.gross, record.rebate), record.protocol);
            credit(&mut cell.net, net);
            credit(&mut cell.primary_paid, amount);
            let target = recipient_row(self.users.entry(*recipient));
            let credited = ensure(entry(&mut target.credits, token));
            credit(&mut credited.credited, amount);
        }
        if let Some(Secondary { rows, total, remainder }) = &record.secondary {
            if *total == 0 {
                return;
            }
            let whole = *total as f64;
            let mut left = *total;
            for &Split { numerator, recipient } in rows {
                let fraction = numerator as f64 / 100_000.0;
                // Every split uses the original total. Never clip to the remainder.
                let amount = if fraction <= 1.01 {
                    let product = fraction * whole;
                    let product = if product == f64::INFINITY {
                        0.0
                    } else if product > u64::MAX as f64 {
                        u64::MAX as f64
                    } else {
                        product
                    };
                    Some(product as u64)
                } else {
                    None
                };
                let Some(amount) = amount else { continue };
                if let Some(next) = left.checked_sub(amount) {
                    self.credit_secondary(&recipient, token, amount);
                    left = next;
                }
            }
            self.credit_secondary(remainder, token, left);
        }
    }
}
