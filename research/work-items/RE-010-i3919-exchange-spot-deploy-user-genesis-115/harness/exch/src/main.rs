#![forbid(unsafe_code)]
#![allow(dead_code)]

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

use base_l1map::L1Map;
use ext::*;
use indexmap::IndexMap;
use std::hash::{BuildHasherDefault, DefaultHasher};
use std::hint::black_box;
use std::sync::LazyLock;

static GUARD: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0u64; 3]));

pub struct SimAux;

#[repr(C)]
pub struct LiveAux(pub [u8; 0xb70]);

#[repr(C)]
pub struct Vault(pub [u64; 23]);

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
    pub a: [u8; 0x80],
    pub spot_clearinghouse: SpotClearinghouse,
    pub b: [u8; 0x7c0 - 0x5b0],
    pub aux: A,
    pub c: [u8; 0xa18 - 0x7c0],
    pub vaults: L1Map<User, Vault>,
    pub d: [u8; 0xd88 - 0xa38],
    pub staking: StakingOrHl,
    pub e: [u8; 0x3c90 - 0xd98],
    pub sub_account_tracker: sub_accounts::SubAccountTracker,
    pub z: [u8; 0x100],
}

pub mod impl_spot_deploy {
    use super::*;

    impl<A> Exchange<A> {
        fn is_vault(&self, user: User) -> bool {
            self.vaults.contains_key(&user)
        }

        fn validate_user_genesis(
            &self,
            user: User,
            token: usize,
            user_and_wei: &[(User, Unval<String>)],
            existing_token_and_wei: &[(usize, Unval<String>)],
            blacklist_users: Option<&Vec<(User, bool)>>,
        ) -> Result<(Vec<(User, u64)>, Vec<(usize, u64)>), L1Error> {
            LazyLock::force(&GUARD);
            let mut checked_user = std::mem::MaybeUninit::<User>::uninit();
            if user != User::zero()
                && !self.spot_clearinghouse.check_genesis_limits(
                    token,
                    user_and_wei,
                    existing_token_and_wei,
                )?
            {
                return Err(L1Error::SpotDeploy(
                    "at most 10000 genesis users and 2 anchor tokens are allowed",
                ));
            }
            self.spot_clearinghouse.check_genesis_update(
                token,
                user_and_wei,
                existing_token_and_wei,
                blacklist_users,
            )?;
            let mut iter = user_and_wei.iter();
            if !user_and_wei.is_empty() {
                if iter.any(|(u, _)| {
                    let up = checked_user.write(*u);
                    self.is_vault(*up) || self.sub_account_tracker.is_sub_account(up)
                }) {
                    return Err(L1Error::SpotDeploy(
                        "vaults and subaccounts are not allowed in genesis",
                    ));
                }
            }
            let mut parsed_users = Vec::new();
            for (u, raw_wei) in user_and_wei {
                let wei = raw_wei.validate()?.parse::<u64>()?;
                parsed_users.push((*u, wei));
            }
            let mut parsed_existing = Vec::new();
            for &(existing_token, ref raw_wei) in existing_token_and_wei {
                let existing_token = self
                    .spot_clearinghouse
                    .meta
                    .validate_token(existing_token)?;
                if !self
                    .spot_clearinghouse
                    .token_to_max_supply
                    .contains_key(&existing_token)
                {
                    return Err(L1Error::SpotDeploy("missing token max_supply"));
                }
                let wei = raw_wei.validate()?.parse::<u64>()?;
                parsed_existing.push((existing_token, wei));
                let _ = self.spot_clearinghouse.compute_existing_distribution(
                    token,
                    existing_token,
                    wei,
                    &self.staking,
                    blacklist_users,
                )?;
            }
            Ok((parsed_users, parsed_existing))
        }

        #[inline(never)]
        pub fn spot_deploy_user_genesis(
            &mut self,
            user: User,
            token: usize,
            user_and_wei: &[(User, Unval<String>)],
            existing_token_and_wei: &[(usize, Unval<String>)],
            blacklist_users: Option<&Vec<(User, bool)>>,
        ) -> Result<(), L1Error> {
            let (parsed_users, parsed_existing) = self.validate_user_genesis(
                user,
                token,
                user_and_wei,
                existing_token_and_wei,
                blacklist_users,
            )?;
            self.spot_clearinghouse
                .write_user_genesis(token, &parsed_users);
            self.spot_clearinghouse
                .write_existing_genesis(token, &parsed_existing);
            if let Some(blacklist_users) = blacklist_users {
                self.spot_clearinghouse
                    .update_genesis_blacklist(token, blacklist_users);
            }
            LazyLock::force(&GUARD);
            Ok(())
        }
    }
}

pub fn get<T>(x: usize) -> T {
    let mut v: Vec<T> = black_box(Vec::new());
    v.swap_remove(x)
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

#[inline(never)]
pub fn run_sim(
    e: &mut Exchange<SimAux>,
    u: User,
    t: usize,
    uw: &[(User, Unval<String>)],
    ew: &[(usize, Unval<String>)],
    bl: Option<&Vec<(User, bool)>>,
) -> Result<(), L1Error> {
    e.spot_deploy_user_genesis(u, t, uw, ew, bl)
}

#[inline(never)]
pub fn run_live(
    e: &mut Exchange<LiveAux>,
    u: User,
    t: usize,
    uw: &[(User, Unval<String>)],
    ew: &[(usize, Unval<String>)],
    bl: Option<&Vec<(User, bool)>>,
) -> Result<(), L1Error> {
    e.spot_deploy_user_genesis(u, t, uw, ew, bl)
}

fn main() {
    let n = std::env::args().count();
    ext_push_u(&mut get(n), get(n));
    ext_push_e(&mut get(n), get(n));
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
        n,
        &get::<Vec<(User, Unval<String>)>>(n),
        &get::<Vec<(usize, Unval<String>)>>(n),
        get(n),
    ));
    let _ = black_box(run_live(
        &mut get::<Vec<Exchange<LiveAux>>>(n)[0],
        get(n),
        n,
        &get::<Vec<(User, Unval<String>)>>(n),
        &get::<Vec<(usize, Unval<String>)>>(n),
        get(n),
    ));
    black_box(
        Exchange::<SimAux>::spot_deploy_user_genesis
            as fn(
                &mut Exchange<SimAux>,
                User,
                usize,
                &[(User, Unval<String>)],
                &[(usize, Unval<String>)],
                Option<&Vec<(User, bool)>>,
            ) -> Result<(), L1Error>,
    );
    black_box(
        Exchange::<LiveAux>::spot_deploy_user_genesis
            as fn(
                &mut Exchange<LiveAux>,
                User,
                usize,
                &[(User, Unval<String>)],
                &[(usize, Unval<String>)],
                Option<&Vec<(User, bool)>>,
            ) -> Result<(), L1Error>,
    );
}
