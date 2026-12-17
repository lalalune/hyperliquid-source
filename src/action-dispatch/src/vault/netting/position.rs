//! The 0x448bc30 position transition called at 0x469bab2. The margin test
//! passes a copy, so even a late rejection leaves the live record intact.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Position {
    pub mode: u32,
    pub divisor: u32,
    pub accumulator: i64,
    pub size: i64,
    pub word18: u64,
    pub word20: u64,
    pub word28: u64,
    pub word30: u64,
    pub word38: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Report {
    SizeDelta,
    Size,
    Accumulator,
    Notional,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The output mode is 2.
    Rejected,
    /// Native fault or panic, represented without unwinding the host.
    ZeroDivisor,
    FeeOutOfRange,
}

#[derive(Clone, Copy, Debug)]
pub struct Change {
    pub price: u64,
    pub delta: i64,
    pub balance: i64,
    pub floor: i64,
    pub cap: u64,
}

fn product(price: u64, size: i64) -> Result<i64, Stop> {
    i64::try_from(price)
        .ok()
        .and_then(|p| p.checked_mul(size))
        .ok_or(Stop::Rejected)
}

fn add(a: i64, b: i64, site: Report, reports: &mut Vec<Report>) -> i64 {
    a.checked_add(b).unwrap_or_else(|| {
        reports.push(site);
        a.saturating_add(b)
    })
}

fn sub(a: i64, b: i64, reports: &mut Vec<Report>) -> i64 {
    a.checked_sub(b).unwrap_or_else(|| {
        reports.push(Report::Notional);
        a.saturating_sub(b)
    })
}

impl Position {
    pub fn update(&mut self, change: Change, reports: &mut Vec<Report>) -> Result<i64, Stop> {
        use Report::{Accumulator, Notional, Size, SizeDelta};
        let Change {
            price,
            delta,
            mut balance,
            floor,
            cap,
        } = change;
        if delta == 0 {
            return Ok(balance);
        }
        self.word28 = 0;
        if add(self.size, delta, SizeDelta, reports).signum() != self.size.signum() {
            self.word20 = 0;
        }
        if self.mode != 1 {
            self.size = add(self.size, delta, Size, reports);
            return Ok(sub(balance, product(price, delta)?, reports));
        }

        // Opposite signs bound the closed amount by the positive operand.
        let mut remaining = delta;
        if self.size != 0 && self.size.signum() != delta.signum() {
            let amount = self.size.unsigned_abs().min(delta.unsigned_abs());
            let closed = delta.signum() * amount as i64;
            let paid = product(price, closed)?;
            let negative = match product(price, self.size) {
                Ok(marked) => add(self.accumulator, marked, Notional, reports) < 0,
                Err(_) => self.size < 0,
            };
            if negative {
                self.accumulator = sub(self.accumulator, paid, reports);
                if amount < delta.unsigned_abs() {
                    balance = add(balance, self.accumulator, Accumulator, reports);
                    self.accumulator = 0;
                }
            } else {
                let fraction = amount as f64 / self.size.unsigned_abs() as f64;
                let share = (self.accumulator as f64 * fraction) as i64;
                self.accumulator = sub(self.accumulator, share, reports);
                balance = add(balance, share, Accumulator, reports);
                balance = sub(balance, paid, reports);
                // The native comparison reports this overflow separately.
                if share.checked_sub(paid).is_none() {
                    reports.push(Notional);
                }
            }
            remaining -= closed;
            self.size += closed;
        }

        if remaining != 0 {
            let effective = if remaining > 0 {
                price.min(cap)
            } else {
                price.max(cap)
            };
            let value = product(effective, remaining)?;
            let fee = value
                .unsigned_abs()
                .checked_div(u64::from(self.divisor))
                .ok_or(Stop::ZeroDivisor)?;
            let fee = i64::try_from(fee).map_err(|_| Stop::FeeOutOfRange)?;
            self.accumulator = add(self.accumulator, fee, Accumulator, reports);
            balance = sub(balance, fee, reports);
            balance = sub(balance, product(price, remaining)?, reports);
            self.size = add(self.size, remaining, Size, reports);
            self.accumulator = sub(self.accumulator, value, reports);
            balance = add(balance, value, Accumulator, reports);
        }
        if balance < floor {
            let shortfall = sub(floor, balance, reports);
            self.accumulator = sub(self.accumulator, shortfall, reports);
            balance = floor;
        }
        if self.size == 0 {
            balance = add(balance, self.accumulator, Accumulator, reports);
            self.accumulator = 0;
        }
        Ok(balance)
    }
}
