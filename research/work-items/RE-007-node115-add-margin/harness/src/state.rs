//! Adding margin to an isolated position to reach a leverage.
use crate::account::{Account, Position};
use crate::meta::{Leverage, Meta, Mode, OracleRow};
use crate::users::{User, Users, NO_ACCOUNT};
use funds::{event, transfer, Error};
use std::panic::Location;

#[repr(C)]
pub struct State {
    pub meta: Meta,
    pub users: Users,
    pub words: [u64; 20],
    pub oracle: Vec<OracleRow>,
}

impl Position {
    #[inline(always)]
    fn notional(&self, mark: u64) -> i64 {
        i64::try_from(mark)
            .ok()
            .and_then(|mark| mark.checked_mul(self.size))
            .unwrap()
    }
}

#[inline(always)]
fn add(a: i64, b: i64) -> i64 {
    match a.checked_add(b) {
        Some(value) => value,
        None => {
            event(0, Location::caller());
            a.saturating_add(b)
        }
    }
}

/// The integer part, zero unless finite and at most `i64::MAX`.
#[inline(always)]
fn whole(value: f64) -> i64 {
    const LIMIT: f64 = 9223372036854775808.0;
    let value = if !value.is_finite() {
        0.0
    } else if value > LIMIT {
        LIMIT
    } else {
        value
    };
    value as i64
}

impl State {
    #[inline(always)]
    fn account(&self, user: User) -> &Account {
        self.users.get(&user).unwrap_or(&NO_ACCOUNT)
    }

    /// Does nothing without an isolated position that needs more margin.
    #[inline(never)]
    pub fn add_margin(&mut self, user: &User, asset: u64, leverage: f64) -> Result<(), Error> {
        if leverage < 0.5 || leverage > 1.0 {
            return Err(Error::E46);
        }
        if self.meta.get(asset).unwrap().mode != Mode::M2 {
            return Err(Error::E14E);
        }
        let account = self.account(*user);
        let Some(position) = account.position(asset).copied() else {
            return Ok(());
        };
        let notional = position.notional(self.oracle[(asset % 10_000) as usize].mark);
        let missing = match position.leverage {
            Leverage::Isolated(_, balance) => {
                let size = notional.unsigned_abs();
                let value = add(notional, balance);
                let size = i64::try_from(size).unwrap();
                let scale = 1.0 / leverage;
                let wanted = whole(size as f64 * scale);
                let missing = || wanted.checked_sub(value);
                missing().ok_or(Error::EC4)?
            }
            Leverage::Cross(_) => 0,
        };
        if missing > 0 {
            transfer(self as *mut State as usize, user, asset, missing)?;
        }
        Ok(())
    }
}
