// SPDX-License-Identifier: MIT
// Node 115, 0x3c15ba0. Continue the indexed tracker probe after computing
// the signed fee. Construct the owned result before the fallible split.
impl StakeTracker {
    pub fn perp_quote(&self, req: &Request) -> Quote {
        let user = req.user;
        let state = if user == Address([255; 20]) || user == Address([254; 20]) {
            State::default()
        } else {
            lookup(&self.users, &{ user })
                .and_then(|row| row.state)
                .unwrap_or(State {
                    rates: self.rates,
                    ..State::default()
                })
        };
        let old = state.trial.map(|_| {
            let (a, b) = self.legs(req, state.previous);
            a + b
        });
        let (first, second) = self.legs(req, state.rates);
        let n = i64::try_from(req.notional).unwrap() as f64;
        let rate = second + first;
        let fee = truncate(rate * n);
        let mut debit = fee.max(0) as u64;
        let trial = old.map_or(0, |r| truncate((r - rate).max(0.) * n).max(0) as u64);
        debit += trial;

        // Charge first. At this report site no cloned storage is live.
        let mut builder = None;
        if let Some(order) = req.builder {
            let amount = truncate((order.amount as f64 / 100_000.) * n).max(0) as u64;
            debit = debit.checked_add(amount).unwrap_or_else(|| {
                report_overflow(0);
                debit.saturating_add(amount)
            });
            builder = Some(Builder {
                address: order.address,
                amount,
                shares: order.shares.clone(),
            });
        }

        let mut remaining = fee;
        let mut referral = None;
        if fee > 0 {
            let reward = builder
                .as_ref()
                .and_then(|b| self.incremental_discount(&{ b.address }, &{ req.user }, req.mode))
                .map_or(0, |r| truncate(r * fee as f64).max(0));
            if reward > 0 {
                if let Some(b) = &mut builder {
                    b.amount += reward as u64;
                }
                remaining -= reward;
            } else if let Some(recipient) = lookup(&self.users, &user).and_then(|row| row.referrer)
            {
                let fraction = self.referrer_fraction(&{ recipient }, &{ req.user }, req.mode);
                let amount = truncate(fraction * fee as f64).max(0);
                remaining -= amount;
                referral = Some(Credit {
                    amount: amount as u64,
                    recipient,
                });
            }
        }

        // A report during split construction now drops the result field.
        Quote {
            referral,
            builder,
            debit,
            rebate: fee.min(0).unsigned_abs(),
            trial,
            split: {
                let p = if rate == 0. { 0. } else { first / rate };
                let left = truncate(remaining as f64 * p);
                let right = remaining.checked_sub(left).unwrap_or_else(|| {
                    report_overflow(0);
                    remaining.saturating_sub(left)
                });
                [left, right]
            },
        }
    }
}

#[cfg(test)]
mod checks;

#[global_allocator]
static JEM: jem_abi::Jemalloc = jem_abi::Jemalloc;
