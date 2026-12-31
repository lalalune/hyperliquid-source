#![forbid(unsafe_code)]
#![allow(dead_code)]

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

use base_l1map::L1Map;
use ext::*;
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::hash::{BuildHasherDefault, DefaultHasher};
use std::hint::black_box;

pub struct SimAux;

#[repr(C)]
pub struct LiveAux(pub [u8; 0xb70]);

#[repr(C)]
pub struct PerpUserState(pub [u64; 15]);

#[repr(C)]
pub struct SpotUserState(pub [u64; 10]);

#[repr(C)]
pub struct Vault(pub [u64; 23]);

#[repr(C)]
pub struct PerpDex {
    pub a: [u8; 0x60],
    pub user_states: IndexMap<User, PerpUserState>,
    pub z: [u8; 0x468],
}

impl PerpDex {
    pub fn contains_user(&self, user: User) -> bool {
        self.user_states.contains_key(&user)
    }
}

pub mod sub_accounts {
    use super::*;

    #[repr(C)]
    pub struct SubAccountTracker {
        pub prefix: [u8; 0x10],
        pub sub_account_to_user: IndexMap<User, User>,
    }

    impl SubAccountTracker {
        pub fn is_sub_account(&self, user: &User) -> bool {
            self.sub_account_to_user.contains_key(user)
        }
    }
}

#[repr(C)]
pub struct Exchange<A> {
    pub a: [u8; 0x3f0],
    pub spot_users: IndexMap<User, SpotUserState>,
    pub b: [u8; 0x388],
    pub aux: A,
    pub perp_dexs: Vec<PerpDex>,
    pub c: [u8; 0x240],
    pub vaults: L1Map<User, Vault>,
    pub d: [u8; 0x3258],
    pub sub_account_tracker: sub_accounts::SubAccountTracker,
    pub e: [u8; 0x330],
    pub multi_sig_tracker: MultiSigTracker,
    pub z: [u8; 0x100],
}

pub mod impl_user {
    use super::*;

    impl<A> Exchange<A> {
        fn spot_contains_user(&self, user: User) -> bool {
            self.spot_users.contains_key(&user)
        }

        fn user_exists(&self, user: User) -> bool {
            self.perp_dexs.iter().any(|dex| dex.contains_user(user))
                || self.spot_contains_user(user)
        }

        fn is_vault(&self, user: User) -> bool {
            self.vaults.contains_key(&user)
        }

        fn is_vault_or_sub_account(&self, user: User) -> bool {
            self.is_vault(user) || self.sub_account_tracker.is_sub_account(&user)
        }

        #[inline(never)]
        pub fn convert_to_multi_sig_user(
            &mut self,
            user: User,
            signers: Option<MultiSigSigners>,
        ) -> Result<(), L1Error> {
            if !self.user_exists(user) {
                return Err(L1Error::MultiSigUserNotFound);
            }
            let Some(signers) = signers else {
                return self.multi_sig_tracker.remove_user(user);
            };
            for &signer in &signers.authorized_users {
                if !self.user_exists(signer) {
                    return Err(L1Error::MultiSigSignerNotFound);
                }
                if self.is_vault_or_sub_account(signer) {
                    return Err(L1Error::MultiSigInvalidSigner);
                }
                if signer == user {
                    return Err(L1Error::MultiSigSelfSigner);
                }
            }
            self.multi_sig_tracker
                .register_user(user, signers.authorized_users, signers.threshold)
        }
    }
}

pub fn get<T>(x: usize) -> T {
    let mut v: Vec<T> = black_box(Vec::new());
    v.swap_remove(x)
}

pub mod perp_ops {
    use super::*;

    #[inline(never)]
    pub fn p_get(m: &IndexMap<User, PerpUserState>, u: &User) -> bool {
        m.get(u).is_some()
    }

    #[inline(never)]
    pub fn p_get_mut(m: &mut IndexMap<User, PerpUserState>, u: &User) -> bool {
        m.get_mut(u).is_some()
    }

    #[inline(never)]
    pub fn p_swap(m: &mut IndexMap<User, PerpUserState>, u: &User) -> bool {
        m.swap_remove(u).is_some()
    }
}

pub mod spot_ops {
    use super::*;

    #[inline(never)]
    pub fn s_get(m: &IndexMap<User, SpotUserState>, u: &User) -> bool {
        m.get(u).is_some()
    }

    #[inline(never)]
    pub fn s_get_mut(m: &mut IndexMap<User, SpotUserState>, u: &User) -> bool {
        m.get_mut(u).is_some()
    }

    #[inline(never)]
    pub fn s_swap(m: &mut IndexMap<User, SpotUserState>, u: &User) -> bool {
        m.swap_remove(u).is_some()
    }
}

pub mod sub_ops {
    use super::*;

    #[inline(never)]
    pub fn sub_ins(m: &mut IndexMap<User, User>, k: User, v: User) -> Option<User> {
        m.insert(k, v)
    }

    #[inline(never)]
    pub fn sub_alt1(m: &IndexMap<User, User, BuildHasherDefault<DefaultHasher>>, u: &User) -> bool {
        m.contains_key(u)
    }

    #[inline(never)]
    pub fn sub_alt2(
        m: &IndexMap<User, User, BuildHasherDefault<DefaultHasher>>,
        u: &User,
    ) -> Option<usize> {
        m.get_index_of(u)
    }
}

pub mod set_ops {
    use super::*;

    #[inline(never)]
    pub fn consume_set(s: BTreeSet<User>) {
        for u in s {
            black_box(u);
        }
    }
}

#[inline(never)]
pub fn run_sim(
    e: &mut Exchange<SimAux>,
    u: User,
    s: Option<MultiSigSigners>,
) -> Result<(), L1Error> {
    e.convert_to_multi_sig_user(u, s)
}

#[inline(never)]
pub fn run_live(
    e: &mut Exchange<LiveAux>,
    u: User,
    s: Option<MultiSigSigners>,
) -> Result<(), L1Error> {
    e.convert_to_multi_sig_user(u, s)
}

fn main() {
    let n = std::env::args().count();
    set_ops::consume_set(get(n));
    black_box(perp_ops::p_get(
        &get::<Vec<IndexMap<User, PerpUserState>>>(n)[0],
        &get(n),
    ));
    black_box(perp_ops::p_get_mut(
        &mut get::<Vec<IndexMap<User, PerpUserState>>>(n)[0],
        &get(n),
    ));
    black_box(perp_ops::p_swap(
        &mut get::<Vec<IndexMap<User, PerpUserState>>>(n)[0],
        &get(n),
    ));
    black_box(spot_ops::s_get(
        &get::<Vec<IndexMap<User, SpotUserState>>>(n)[0],
        &get(n),
    ));
    black_box(spot_ops::s_get_mut(
        &mut get::<Vec<IndexMap<User, SpotUserState>>>(n)[0],
        &get(n),
    ));
    black_box(spot_ops::s_swap(
        &mut get::<Vec<IndexMap<User, SpotUserState>>>(n)[0],
        &get(n),
    ));
    black_box(sub_ops::sub_ins(
        &mut get::<Vec<IndexMap<User, User>>>(n)[0],
        get(n),
        get(n),
    ));
    black_box(sub_ops::sub_alt1(
        &get::<Vec<IndexMap<User, User, BuildHasherDefault<DefaultHasher>>>>(n)[0],
        &get(n),
    ));
    black_box(sub_ops::sub_alt2(
        &get::<Vec<IndexMap<User, User, BuildHasherDefault<DefaultHasher>>>>(n)[0],
        &get(n),
    ));
    let _ = black_box(run_sim(
        &mut get::<Vec<Exchange<SimAux>>>(n)[0],
        get(n),
        get(n),
    ));
    let _ = black_box(run_live(
        &mut get::<Vec<Exchange<LiveAux>>>(n)[0],
        get(n),
        get(n),
    ));
    black_box(
        Exchange::<SimAux>::convert_to_multi_sig_user
            as fn(&mut Exchange<SimAux>, User, Option<MultiSigSigners>) -> Result<(), L1Error>,
    );
    black_box(
        Exchange::<LiveAux>::convert_to_multi_sig_user
            as fn(&mut Exchange<LiveAux>, User, Option<MultiSigSigners>) -> Result<(), L1Error>,
    );
}
