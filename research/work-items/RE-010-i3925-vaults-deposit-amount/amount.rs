//! `l1/src/vault/mod.rs`: one account's contribution to vault equity.
use hl_i3925_dep_base::{Holdings, Map, MarginMode, PerpAccount, User, may_panic, report};
use std::hint::black_box;
use std::panic::Location;
use std::sync::LazyLock;

#[inline(never)]
fn perp_default() -> PerpAccount {
    PerpAccount::default()
}
#[inline(never)]
fn spot_default() -> SpotAccount {
    SpotAccount::default()
}

static EMPTY_PERP: LazyLock<PerpAccount> = LazyLock::new(perp_default);
static EMPTY_SPOT: LazyLock<SpotAccount> = LazyLock::new(spot_default);

use indexmap::IndexMap;
#[derive(Eq, PartialEq, Copy, Clone)]
struct Key<const N: usize = 20>([u8; N]);
impl<const N: usize> std::hash::Hash for Key<N> {
    #[inline(always)]
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}
type UserMap<V> = IndexMap<Key, V>;

/// Token balances of one account. The first value word is the total.
#[derive(Default)]
#[repr(C)]
pub struct SpotAccount {
    balances: Map<u64, [u64; 3]>,
    other: Map<u64, u64>,
    a: u64,
    b: u64,
}

/// Perpetuals state: accounts at +0x60, asset rows at +0x148.
#[repr(C)]
pub struct Perps {
    pad0: [u64; 12],
    accounts: UserMap<PerpAccount>,
    pad1: [u64; 0x14],
    assets: Vec<u64>,
}

impl Perps {
    fn account_value(&self, user: Key) -> i64 {
        self.accounts
            .get(&user)
            .unwrap_or(&*EMPTY_PERP)
            .totals(true, MarginMode::Direct, &self.assets, &self.pad0)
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
    fn account(&self, user: Key) -> &SpotAccount {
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

/// `0x3694920`, stub: value of a holding, or an error code.
#[inline(never)]
pub(crate) fn holding_value(
    held: &Map<u64, [u64; 4]>,
    token: u64,
    round_up: bool,
    prices: &Map<u64, [u64; 22]>,
) -> Result<u64, PriceError> {
    may_panic();
    black_box((held, token, round_up, prices));
    black_box(Err(PriceError::E9))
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
        let perp = self.perps.account_value(Key(*user));
        let mut spot = self
            .spot
            .account(Key(*user))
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
    black_box(writes::<PerpAccount> as *const ());
    black_box(writes::<SpotAccount> as *const ());
    black_box(alt::<16> as *const ());
    black_box(other_caller as *const ());
}

#[inline(never)]
fn writes<V: Default>(m: &mut UserMap<V>, k: &Key) {
    black_box(m.get_mut(k));
    black_box(m.get_full(k));
    black_box(m.entry(*k).or_default());
}

#[inline(never)]
fn alt<const N: usize>(m: &mut IndexMap<Key<N>, u64>, k: &Key<N>) {
    black_box(m.get(k));
    black_box(m.get_mut(k));
    black_box(m.get_full(k));
    black_box(m.entry(*k).or_default());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn lookup_paths() {
        assert_eq!(size_of::<PerpAccount>(), 120);
        assert_eq!(size_of::<SpotAccount>(), 80);
        assert_eq!(offset_of!(Perps, accounts), 0x60);
        assert_eq!(offset_of!(Perps, assets), 0x148);
        assert_eq!(offset_of!(Spot, accounts), 0x370);
        assert_eq!(offset_of!(SpotAccount, balances), 0);
        let mut perps = Perps {
            pad0: [0; 12],
            accounts: IndexMap::new(),
            pad1: [0; 20],
            assets: Vec::new(),
        };
        let mut spot = Spot {
            pad: [0; 110],
            accounts: IndexMap::new(),
        };
        let mut holdings = Holdings {
            pad: [0; 11],
            prices: Map::default(),
            users: Map::default(),
        };
        let a = Key([0; 20]);
        let mut b = a;
        b.0[19] = 1;
        for count in [0, 1, 2] {
            if count > 0 {
                let key = if count == 1 { a } else { b };
                perps.accounts.insert(key, perp_default());
                spot.accounts.insert(key, spot_default());
            }
            for tree in [false, true] {
                for amount in [0, 99, 100, 101, u64::MAX] {
                    if let Some(row) = spot.accounts.get_mut(&a) {
                        let values = [(0, [amount, 0, 0]), (1, [999, 0, 0])];
                        row.balances = if tree {
                            Map::Large(values.into())
                        } else {
                            Map::Small(values.into())
                        };
                    }
                    holdings.users = if tree {
                        Map::Large([(0, [1; 4])].into())
                    } else {
                        Map::Small([(1, [1; 4])].into())
                    };
                    let ctx = Accounts {
                        perps: &perps,
                        spot: &spot,
                        holdings: &holdings,
                    };
                    assert_eq!(
                        ctx.vault_amount(&a.0),
                        1 + if count > 0 { (amount / 100) as i64 } else { 0 }
                    );
                    assert_eq!(ctx.vault_amount(&b.0), 1);
                }
            }
        }
        assert_eq!(add_i64(i64::MAX, 1), i64::MAX);
        assert_eq!(add_i64(i64::MIN, -1), i64::MIN);
        assert_eq!(add_u64(u64::MAX, 1), u64::MAX);
    }
}
