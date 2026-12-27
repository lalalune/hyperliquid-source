//! One value for each class of holdings.
use crate::{clearinghouses::{Clearinghouse, Clearinghouses}, qtys::{Ntl, Signed}, spot::{Books, Spot, User}};
use crate::staking::Free;
use val_base::l1_map::L1Map;

pub struct Vault([u64; 23]);
pub struct Accounts([u64; 11]);
pub struct Account([u64; 4]);
pub struct Terms([u64; 31]);

#[derive(Clone, Copy)]
pub struct View<'a> {
    first: &'a Clearinghouse,
    spot: &'a Spot,
    accounts: &'a Accounts,
}

unsafe extern "Rust" {
    fn equity(vault: &Vault, user: User, view: View<'_>) -> Ntl;
    fn spot_total(spot: &Spot, user: User, books: &Books) -> Ntl;
    fn account(accounts: &Accounts, user: User) -> &Account;
    fn account_value(account: &Account, terms: &Terms, spot: &Spot, books: &Books) -> Signed;
}

#[inline(never)]
fn vault_equity(vault: &Vault, user: User, view: View<'_>) -> Ntl {
    unsafe { equity(vault, user, view) }
}

/// The node has this function for two layouts: from the clearinghouses on, the second one lies 0xb70 bytes later.
/// What the longer middle part holds is not known.
#[cfg(not(feature = "later"))]
type Middle = [u64; 0];
#[cfg(feature = "later")]
type Middle = [u64; 0x16e];

#[repr(C)]
pub struct Exchange {
    before: [u64; 16],
    pub(crate) spot: Spot,
    gap0: [u64; 182],
    accounts: Accounts,
    terms: Terms,
    middle: Middle,
    dexes: Clearinghouses,
    gap1: [u64; 72],
    vaults: L1Map<User, Vault>,
    gap2: [u64; 106],
    pub(crate) free: Free,
    gap3: [std::cell::Cell<u64>; 1446],
    pub(crate) books: Books,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    const LATER: usize = size_of::<Middle>();
    assert!(offset_of!(Exchange, spot) == 0x80);
    assert!(offset_of!(Exchange, accounts) == 0x670);
    assert!(offset_of!(Exchange, terms) == 0x6c8);
    assert!(offset_of!(Exchange, dexes) == 0x7c0 + LATER);
    assert!(offset_of!(Exchange, vaults) == 0xa18 + LATER);
    assert!(offset_of!(Exchange, free) == 0xd88 + LATER);
    assert!(offset_of!(Exchange, books) == 0x3ad8 + LATER);
};

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Class { Perps, Spot, Staked, Account, Vaults }

impl Exchange {
    fn view(&self) -> View<'_> {
        View { first: self.dexes.first(), spot: &self.spot, accounts: &self.accounts }
    }

    fn vaults_value(&self, user: User) -> Signed {
        let first = self.dexes.first();
        let view = self.view();
        let values: Vec<Ntl> = self.vaults.values().map(|vault| vault_equity(vault, user, view)).collect();
        values.into_iter().map(|value| first.in_quote(value)).sum::<Ntl>().into()
    }

    #[inline(never)]
    pub fn class_value(&self, class: Class, user: &User) -> Signed {
        match class {
            Class::Perps => self.dexes.0.iter().map(|dex| dex.value(*user)).sum(),
            Class::Spot => {
                let (spot, books) = (&self.spot, &self.books);
                unsafe { spot_total(spot, *user, books) }.into()
            }
            Class::Staked => self.staked_value(user),
            Class::Account => unsafe { account_value(account(&self.accounts, *user), &self.terms, &self.spot, &self.books) },
            Class::Vaults => self.vaults_value(*user),
        }
    }
}
