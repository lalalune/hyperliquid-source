//! `l1/src/vault/mod.rs`: one account's contribution to vault equity.
use hl_i3925_b3_base::{may_panic, report, Holdings, Map, MarginMode, PerpAccount, User};
use std::hint::black_box;
use std::panic::Location;
use std::sync::LazyLock;

static EMPTY_PERP: LazyLock<PerpAccount> = LazyLock::new(PerpAccount::default);
static EMPTY_SPOT: LazyLock<SpotAccount> = LazyLock::new(SpotAccount::default);

/// Address-keyed index map. Only the lookup calls (`0x4716be0`, `0x4716cc0`)
/// are part of the matched function; the body here is a stub.
pub struct UserMap<V>([u64; 9], Option<Box<V>>);

impl<V> UserMap<V> {
    #[inline(never)]
    pub(crate) fn get(&self, user: &User) -> Option<&V> {
        may_panic();
        black_box((self as *const _ as usize, user));
        self.1.as_deref()
    }
}

/// Token balances of one account. The first value word is the total.
#[derive(Default)]
pub struct SpotAccount {
    balances: Map<u64, [u64; 3]>,
    rest: [u64; 6],
}

/// Perpetuals state: accounts at +0x60, asset rows at +0x148.
#[repr(C)]
pub struct Perps {
    pad0: [u64; 12],
    accounts: UserMap<PerpAccount>,
    pad1: [u64; 0x13],
    assets: Vec<u64>,
}

impl Perps {
    fn account_value(&self, user: User) -> i64 {
        self.accounts
            .get(&user)
            .unwrap_or(&*EMPTY_PERP)
            .totals(true, MarginMode::Direct, &self.assets, self)
            .0
    }
}

/// Spot state: accounts at +0x370.
#[repr(C)]
pub struct Spot {
    pad: [u64; 0x6e],
    accounts: UserMap<SpotAccount>,
}

impl Spot {
    #[inline]
    fn account(&self, user: User) -> &SpotAccount {
        self.accounts.get(&user).unwrap_or(&*EMPTY_SPOT)
    }
}

/// One-byte error code returned by the price lookup (2, 3 and 9 are seen).
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum PriceError {
    E0,
    E1,
    E2,
    E3,
    E4,
    E5,
    E6,
    E7,
    E8,
    E9,
}

/// `0x3694920`: value of a holding at the bid or ask price, rounded down or up.
#[inline(never)]
pub(crate) fn holding_value(
    held: &Map<u64, [u64; 4]>,
    token: u64,
    round_up: bool,
    prices: &Map<u64, [u64; 22]>,
) -> Result<u64, PriceError> {
    let Some(row) = prices.get(&{ token }) else {
        return Err(PriceError::E9);
    };
    let side = !round_up as usize;
    let px = row[11 + 4 * side];
    if let Some(h) = held.get(&{ token }) {
        mul_div(h[1 + 2 * side], px, round_up)
    } else {
        Ok(0)
    }
}

/// `amount * price / 1e14`, rounded down or up.
#[inline]
fn mul_div(amt: u64, px: u64, round_up: bool) -> Result<u64, PriceError> {
    let prod = amt as u128 * px as u128;
    let q = if round_up {
        prod.div_ceil(100_000_000_000_000)
    } else {
        prod / 100_000_000_000_000
    };
    match u64::try_from(q) {
        Err(_) => Err(PriceError::E3),
        Ok(q) if amt == 0 && q != 0 => Err(PriceError::E2),
        Ok(q) => Ok(q),
    }
}

/// Second caller with other arguments, so that token 0 and `round_up = false`
/// are not propagated into the stub.
#[inline(never)]
fn other_caller(held: &Map<u64, [u64; 4]>, token: u64, up: bool, prices: &Map<u64, [u64; 22]>) {
    let _ = black_box(holding_value(held, token, up, prices));
    let _ = black_box(holding_value(held, token + 1, !up, prices));
}

#[track_caller]
fn add_u64(a: u64, b: u64) -> u64 {
    match a.checked_add(b) {
        Some(v) => v,
        None => {
            report(0, Location::caller());
            a.saturating_add(b)
        }
    }
}

#[track_caller]
fn add_i64(a: i64, b: i64) -> i64 {
    match a.checked_add(b) {
        Some(v) => v,
        None => {
            report(0, Location::caller());
            a.saturating_add(b)
        }
    }
}

/// The three states the helper reads.
pub struct Accounts<'a> {
    perps: &'a Perps,
    spot: &'a Spot,
    holdings: &'a Holdings,
}

impl Accounts<'_> {
    /// `0x44a9430`.
    #[inline(never)]
    pub fn vault_amount(&self, user: &User) -> i64 {
        let perp = self.perps.account_value(*user);
        let mut spot = self
            .spot
            .account(*user)
            .balances
            .get(&0)
            .map(|b| b[0])
            .unwrap_or_default();
        let held = self.holdings.of(&{ *user });
        let extra = held
            .contains_key(&0)
            .then(|| holding_value(held, 0, false, &self.holdings.prices));
        if let Some(extra) = extra {
            spot = add_u64(spot, extra.unwrap_or(0));
        }
        add_i64(perp, (spot / 100) as i64)
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(Accounts::vault_amount as *const ());
    black_box(other_caller as *const ());
    black_box(holding_value as *const ());
}
