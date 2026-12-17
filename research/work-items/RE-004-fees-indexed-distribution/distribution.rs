// SPDX-License-Identifier: MIT
//! Distribution of a scaled fee record, node #115 at 0x3c1ae50.
use super::*;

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

#[inline(always)]
fn subtract(a: u64, b: u64) -> u64 {
    match a.checked_sub(b) {
        Some(x) => x,
        None => {
            report_overflow(OverflowKind::UnsignedSub);
            0
        }
    }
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
        add(&mut cell.protocol, record.protocol);
        if let Some((amount, ref recipient)) = record.primary {
            let net = subtract(subtract(record.gross, record.rebate), record.protocol);
            add(&mut cell.net, net);
            add(&mut cell.primary_paid, amount);
            let target = recipient_row(self.users.entry(*recipient));
            let credit = ensure(entry(&mut target.credits, token));
            add(&mut credit.credited, amount);
        }
        if let Some(Secondary {
            rows,
            total,
            remainder,
        }) = &record.secondary
        {
            if *total == 0 {
                return;
            }
            let mut left = *total;
            for &Split {
                numerator,
                recipient,
            } in rows
            {
                let fraction = numerator as f64 / 100_000.0;
                if fraction <= 1.01 {
                    // Every split uses the original total. Never clip to the remainder.
                    let product = fraction * *total as f64;
                    let amount = if product.is_finite() {
                        product.min(u64::MAX as f64) as u64
                    } else {
                        0
                    };
                    if let Some(next) = left.checked_sub(amount) {
                        self.credit_secondary(&recipient, token, amount);
                        left = next;
                    }
                }
            }
            self.credit_secondary(remainder, token, left);
        }
    }
}
