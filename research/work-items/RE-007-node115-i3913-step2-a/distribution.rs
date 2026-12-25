// SPDX-License-Identifier: MIT
//! Adapted from the MIT indexed distribution and fee-distribution identity
//! probes. This module is compiled inside a scratch copy of IndexedLedger.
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
        Some(result) => result,
        None => {
            report_115::report(0);
            0
        }
    }
}

#[inline(always)]
fn accumulate(dest: &mut u64, amount: u64) {
    let old = *dest;
    *dest = match old.checked_add(amount) {
        Some(result) => result,
        None => {
            report_115::report(0);
            old.saturating_add(amount)
        }
    };
}

// Keep the recipient pointer live at the call boundary. The observed callee
// immediately reuses RSI. Its original capture type is unknown.
#[inline(never)]
pub fn recipient_row<'a>(
    item: indexmap::map::Entry<'a, UserAddress, UserRow>,
    key: &UserAddress,
) -> &'a mut UserRow {
    item.or_insert_with(|| {
        std::hint::black_box(key);
        UserRow::default()
    })
}

impl IndexedLedger {
    #[inline(never)]
    pub fn distribute(&mut self, user: &UserAddress, token: u64, record: &Record) {
        let row = user_row(self.users.entry(*user));
        let cell = ensure(entry(&mut row.credits, token));
        accumulate(&mut cell.protocol, record.protocol);
        if let Some((amount, ref recipient)) = record.primary {
            let net = subtract(subtract(record.gross, record.rebate), record.protocol);
            accumulate(&mut cell.net, net);
            accumulate(&mut cell.primary_paid, amount);
            let target = recipient_row(self.users.entry(*recipient), recipient);
            let credit = ensure(entry(&mut target.credits, token));
            accumulate(&mut credit.credited, amount);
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
            let payout = |fraction: f64| {
                let product = fraction * *total as f64;
                let bounded = if !(product < f64::INFINITY) {
                    0.0
                } else if product > u64::MAX as f64 {
                    u64::MAX as f64
                } else {
                    product
                };
                bounded as u64
            };
            // A rejected row and an approved zero payout take different paths.
            for (recipient, possible) in rows.iter().map(|row| {
                let fraction = row.numerator as f64 / 100_000.0;
                (row.recipient, (fraction <= 1.01).then(|| payout(fraction)))
            }) {
                if let Some(amount) = possible {
                    if let Some(next) = left.checked_sub(amount) {
                        self.row_credit(recipient, token, amount);
                        left = next;
                    }
                }
            }
            self.credit_secondary(remainder, token, left);
        }
    }

    // The row owns its address copy. The fallback borrows directly from
    // the record. Verify this adapter compiles to a single tail jump.
    #[inline(never)]
    pub fn row_credit(&mut self, recipient: UserAddress, token: u64, amount: u64) {
        self.credit_secondary(&recipient, token, amount);
    }
}
