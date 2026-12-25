#![forbid(unsafe_code)]
#![allow(dead_code)]
use hl_vmod_base::{
    bounded_text, err::L1Err, may_panic, pin_bt_iter, Holdings, Map, MapIter, MarginMode,
    PerpAccount, Relationship, Spot, User, Vault,
};
use std::collections::{btree_map, BTreeSet};
use std::hint::black_box;
use std::sync::LazyLock;

static EMPTY_PERP: LazyLock<PerpAccount> = LazyLock::new(PerpAccount::default);

pub struct UserMap<V>([u64; 9], Option<Box<V>>);

impl<V> UserMap<V> {
    #[inline(never)]
    pub(crate) fn get(&self, user: &User) -> Option<&V> {
        may_panic();
        black_box((self as *const _ as usize, user));
        self.1.as_deref()
    }
}

#[repr(C)]
pub struct Perps {
    pad0: [u64; 12],
    accounts: UserMap<PerpAccount>,
    pad1: [u64; 0x13],
    assets: Vec<u64>,
}

impl Perps {
    fn account_totals(&self, user: User) -> hl_vmod_base::PerpTotals {
        self.accounts
            .get(&user)
            .unwrap_or(&*EMPTY_PERP)
            .totals(true, MarginMode::Direct, &self.assets, self)
    }
}

pub struct Accounts<'a> {
    pub perps: &'a Perps,
    pub spot: &'a Spot,
    pub holdings: &'a Holdings,
}

#[inline(never)]
fn iter_spot<'a>(m: &'a Map<u64, [u64; 3]>) -> MapIter<'a, u64, [u64; 3]> {
    match m {
        Map::Small(v) => MapIter::Small(v.iter()),
        Map::Large(b) => MapIter::Large(b.iter()),
    }
}

#[inline(never)]
fn iter_hold<'a>(m: &'a Map<u64, [u64; 4]>) -> MapIter<'a, u64, [u64; 4]> {
    match m {
        Map::Small(v) => MapIter::Small(v.iter()),
        Map::Large(b) => MapIter::Large(b.iter()),
    }
}

pub struct VaultModifyAction {
    pub vault_address: User,
    pub name: Option<String>,
    pub description: Option<String>,
    pub leader_commission_bps: Option<u64>,
    pub lockup_seconds: Option<u64>,
    pub allow_deposits: Option<bool>,
    pub always_close_on_withdraw: Option<bool>,
    pub convert_to_parent: bool,
    pub flag_b7: Option<bool>,
}

fn signed_usd(usd: u64) -> Result<i64, L1Err> {
    let signed = i64::try_from(usd).map_err(|_| L1Err::UsdOutOfRange(usd))?;
    if signed < i64::MAX / 10 {
        Ok(signed)
    } else {
        Err(L1Err::UsdOutOfRange(usd))
    }
}

fn values<'a, K, V>(m: &'a Map<K, V>) -> impl Iterator<Item = &'a V> {
    m.iter().map(|(_, v)| v)
}

#[inline(never)]
pub fn vault_modify(
    vault: &mut Vault,
    action: VaultModifyAction,
    accounts: &Accounts<'_>,
) -> Result<(), L1Err> {
    let VaultModifyAction {
        vault_address,
        name,
        description,
        leader_commission_bps,
        lockup_seconds,
        allow_deposits,
        always_close_on_withdraw,
        convert_to_parent,
        flag_b7,
    } = action;
    if vault_address != { vault.vault_address } {
        return Ok(());
    }
    let Accounts {
        perps,
        spot,
        holdings,
    } = *accounts;
    if convert_to_parent {
        if !matches!(vault.relationship, Relationship::Normal) {
            return Ok(());
        }
        if perps.account_totals(vault.vault_address).2 != 0 {
            return Ok(());
        }
        vault.relationship = Relationship::Parent(BTreeSet::new());
    }
    if let Some(name) = name {
        let name = bounded_text(name, 100)?;
        if name.len() > 50 {
            return Err(L1Err::VaultNameTooLong);
        }
        if name.len() < 3 {
            return Err(L1Err::VaultNameTooShort);
        }
        vault.name = name;
    }
    if let Some(description) = description {
        let description = bounded_text(description, 250)?;
        if description.len() < 10 {
            return Err(L1Err::VaultDescriptionTooShort);
        }
        vault.description = description;
    }
    if let Some(lockup_seconds) = lockup_seconds {
        let signed = signed_usd(lockup_seconds)?;
        if signed > 4_000_000 {
            return Ok(());
        }
        vault.lockup_secs = signed as f64;
    }
    if let Some(bps) = leader_commission_bps {
        let signed = signed_usd(bps)?;
        if signed > 1_000 {
            return Ok(());
        }
        vault.leader_commission = signed as f64 / 10_000.0;
    }
    if let Some(allow_deposits) = allow_deposits {
        vault.flag_b5 = allow_deposits;
    }
    if let Some(always_close) = always_close_on_withdraw {
        vault.flag_b6 = always_close;
    }
    if let Some(flag_b7) = flag_b7 {
        if !matches!(vault.relationship, Relationship::Child) {
            return Ok(());
        }
        if !values(spot.balances_of(vault.vault_address)).all(|b| b[0] == 0)
            || !values(holdings.of(vault.vault_address)).all(|h| h[1] == 0 && h[3] == 0)
        {
            return Ok(());
        }
        vault.flag_b7 = flag_b7;
    }
    Ok(())
}

pub mod extra_cgu {
    use super::*;
    #[inline(never)]
    pub fn touch_spot(m: &Map<u64, [u64; 3]>) -> u64 {
        let mut s = 0u64;
        for (_, b) in iter_spot(m) {
            s = s.wrapping_add(b[0]);
        }
        s
    }
    #[inline(never)]
    pub fn touch_hold(m: &Map<u64, [u64; 4]>) -> u64 {
        let mut s = 0u64;
        for (_, h) in iter_hold(m) {
            s = s.wrapping_add(h[1] | h[3]);
        }
        s
    }
}

pub fn anchor() {
    hl_vmod_base::export_iters();
    black_box(extra_cgu::touch_spot as fn(&Map<u64, [u64; 3]>) -> u64);
    black_box(extra_cgu::touch_hold as fn(&Map<u64, [u64; 4]>) -> u64);
    black_box(vault_modify as fn(&mut Vault, VaultModifyAction, &Accounts<'_>) -> Result<(), L1Err>);
    black_box(
        pin_bt_iter
            as for<'a> fn(
                &mut btree_map::Iter<'a, u64, [u64; 3]>,
                &mut btree_map::Iter<'a, u64, [u64; 4]>,
            ),
    );
}
