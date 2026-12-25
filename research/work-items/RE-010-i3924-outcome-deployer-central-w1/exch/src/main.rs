//! Clean-room MIT reconstruction of Node #115 `action-dispatch` (`#3924`) private callee:
//! - `0x2c5f370..0x2c5f64f` (735 B): central `Exchange<SimAux>::register_outcome_deployer`.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use ext::*;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(not(ctl_wrong_aux_shift))]
pub struct LiveAux(pub [u64; 0xb70 / 8]);

#[cfg(ctl_wrong_aux_shift)]
pub struct LiveAux(pub [u64; 0xb78 / 8]);

pub struct SimAux;

#[repr(C)]
pub struct Exchange<A> {
    pub pad0: [u8; 0x60],
    pub time: Time12,
    pub pad1: [u8; 0x90 - 0x6c],
    pub dex_meta: DexMeta,
    pub pad2: [u8; 0xd8 - 0x90 - 32],
    pub outcome_tracker: OutcomeTracker,
    pub pad3: [u8; 0x230 - 0xd8 - 32],
    pub deployed: u64,
    pub pad4: [u8; 0x270 - 0x238],
    pub max_deployers: u64,
    pub pad5: [u8; 0x2a8 - 0x278],
    pub halted: bool,
    pub pad6: u8,
    pub deployment_enabled: u8,
    pub pad7: [u8; 0x7b8 - 0x2ab],
    pub flag_tier4: bool,
    pub flag_tier2: bool,
    pub pad8: [u8; 0x7c0 - 0x7ba],
    pub aux: A,
    pub venues: Venues,
    pub pad9: [u8; 0x968 - 0x7c0 - 32],
    pub user_states: UserStates,
    pub pad10: [u8; 0x42ac - 0x968 - 8],
    pub is_halted: bool,
}

pub mod helpers {
    use super::*;

    #[inline(never)]
    pub fn lookup_user_state<'a>(states: &'a UserStates, user: &User) -> Option<&'a UserState> {
        if black_box(false) {
            panic!("unwind");
        }
        black_box((states, user));
        black_box(None)
    }

    #[inline(never)]
    pub fn already_activated(user: &User, tracker: &OutcomeTracker) -> bool {
        if black_box(false) {
            panic!("unwind");
        }
        black_box((user, tracker));
        black_box(false)
    }

    #[inline(never)]
    pub fn insert_deployer(
        user: &User,
        mut time: Time12,
        name: String,
        tracker: &mut OutcomeTracker,
    ) {
        time.0 ^= 1;
        black_box((user, time, name, tracker));
    }

    #[inline(never)]
    pub fn burn_fee<A>(ex: &mut Exchange<A>, mut user: User, kind: u32) -> Result<(), L1Error> {
        if black_box(false) {
            panic!("unwind");
        }
        user.0[0] ^= 1;
        black_box((ex as *mut _ as usize, user, kind));
        if black_box(false) {
            return Err(L1Error::Last);
        }
        Ok(())
    }
}

impl<A> Exchange<A> {
    #[inline(never)]
    fn user_state(&self, mut user: User) -> &UserState {
        if black_box(false) { panic!("unwind"); }
        user.0[0] ^= 1;
        black_box((self as *const _ as usize, user));
        black_box(&*DEFAULT_USER_STATE)
    }

    #[inline(always)]
    fn check_user_abstraction(&self, user: &User) -> Result<(), L1Error> {
        if *user == User::default() {
            return Ok(());
        }
        let st = self.user_state(*user);
        #[cfg(not(ctl_wrong_tier_cmp))]
        let ok = if st.tier == Class::C4 {
            self.flag_tier4
        } else {
            self.flag_tier2 || st.tier < Class::C2
        };
        #[cfg(ctl_wrong_tier_cmp)]
        let ok = if st.tier == Class::C4 {
            self.flag_tier4
        } else {
            st.tier < Class::C2 || self.flag_tier2
        };
        if !ok {
            return Err(L1Error::E180);
        }
        Ok(())
    }

    #[inline(never)]
    pub fn register_outcome_deployer(
        &mut self,
        user: &User,
        name: String,
    ) -> Result<(), L1Error> {
        if self.is_halted {
            return Err(L1Error::E108);
        }
        self.check_user_abstraction(user)?;
        if self.halted {
            return Err(L1Error::E193(7));
        }
        let check: Result<(), &'static str> = (|| {
            if self.deployment_enabled != 1 {
                return Err("deployment disabled");
            }
            let s: &str = &name;
            if *user == User::default() {
                return Err("invalid outcome deployer");
            }
            if helpers::already_activated(user, &self.outcome_tracker) {
                return Err("already activated");
            }
            if self.deployed >= self.max_deployers {
                return Err("invalid deployer");
            }
            if is_dup_venue(s, &self.venues, &self.dex_meta) {
                return Err("duplicate venue name");
            }
            Ok(())
        })();
        check.map_err(L1Error::E191)?;
        helpers::burn_fee(self, *user, 3)?;
        let time = self.time;
        helpers::insert_deployer(user, time, name, &mut self.outcome_tracker);
        Ok(())
    }
}

pub mod caller_cgu {
    use super::*;

    #[inline(never)]
    pub fn run_live(ex: &mut Exchange<LiveAux>, u: &User, n: String) -> Result<(), L1Error> {
        let _ = helpers::burn_fee(ex, *u, 4);
        ex.register_outcome_deployer(u, n)
    }

    #[inline(never)]
    pub fn run_sim(ex: &mut Exchange<SimAux>, u: &User, n: String) -> Result<(), L1Error> {
        let _ = helpers::burn_fee(ex, *u, 4);
        ex.register_outcome_deployer(u, n)
    }
}

fn main() {
    black_box(caller_cgu::run_live as *const ());
    black_box(caller_cgu::run_sim as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    fn mk_exchange<A>(aux: A) -> Exchange<A> {
        Exchange {
            pad0: [0; 0x60],
            time: Time12(1, 2, 3),
            pad1: [0; 0x90 - 0x6c],
            dex_meta: DexMeta::default(),
            pad2: [0; 0xd8 - 0x90 - 32],
            outcome_tracker: OutcomeTracker::default(),
            pad3: [0; 0x230 - 0xd8 - 32],
            deployed: 0,
            pad4: [0; 0x270 - 0x238],
            max_deployers: 4,
            pad5: [0; 0x2a8 - 0x278],
            halted: false,
            pad6: 0,
            deployment_enabled: 1,
            pad7: [0; 0x7b8 - 0x2ab],
            flag_tier4: true,
            flag_tier2: true,
            pad8: [0; 0x7c0 - 0x7ba],
            aux,
            venues: Venues::default(),
            pad9: [0; 0x968 - 0x7c0 - 32],
            user_states: UserStates::default(),
            pad10: [0; 0x42ac - 0x968 - 8],
            is_halted: false,
        }
    }

    #[test]
    fn layout_offsets_match_node115() {
        assert_eq!(offset_of!(Exchange<LiveAux>, time), 0x60);
        assert_eq!(offset_of!(Exchange<LiveAux>, dex_meta), 0x90);
        assert_eq!(offset_of!(Exchange<LiveAux>, outcome_tracker), 0xd8);
        assert_eq!(offset_of!(Exchange<LiveAux>, deployed), 0x230);
        assert_eq!(offset_of!(Exchange<LiveAux>, max_deployers), 0x270);
        assert_eq!(offset_of!(Exchange<LiveAux>, halted), 0x2a8);
        assert_eq!(offset_of!(Exchange<LiveAux>, deployment_enabled), 0x2aa);
        assert_eq!(offset_of!(Exchange<LiveAux>, flag_tier4), 0x7b8);
        assert_eq!(offset_of!(Exchange<LiveAux>, flag_tier2), 0x7b9);
        assert_eq!(offset_of!(Exchange<LiveAux>, venues), 0x1330);
        assert_eq!(offset_of!(Exchange<LiveAux>, user_states), 0x14d8);
        assert_eq!(offset_of!(Exchange<LiveAux>, is_halted), 0x4e1c);

        assert_eq!(offset_of!(Exchange<SimAux>, venues), 0x7c0);
        assert_eq!(offset_of!(Exchange<SimAux>, user_states), 0x968);
        assert_eq!(offset_of!(Exchange<SimAux>, is_halted), 0x42ac);
    }

    #[test]
    fn guard_precedence_live_and_sim() {
        let nonzero = User([7u8; 20]);
        let zero = User::default();

        let mut ex = mk_exchange(LiveAux([0; 0xb70 / 8]));
        ex.is_halted = true;
        assert!(matches!(
            ex.register_outcome_deployer(&nonzero, "alpha".into()),
            Err(L1Error::E108)
        ));

        ex.is_halted = false;
        ex.halted = true;
        assert!(matches!(
            ex.register_outcome_deployer(&nonzero, "alpha".into()),
            Err(L1Error::E193(7))
        ));

        ex.halted = false;
        ex.deployment_enabled = 0;
        assert!(matches!(
            ex.register_outcome_deployer(&nonzero, "alpha".into()),
            Err(L1Error::E191("deployment disabled"))
        ));

        ex.deployment_enabled = 1;
        assert!(matches!(
            ex.register_outcome_deployer(&zero, "alpha".into()),
            Err(L1Error::E191("invalid outcome deployer"))
        ));

        ex.deployed = 4;
        ex.max_deployers = 4;
        assert!(matches!(
            ex.register_outcome_deployer(&nonzero, "alpha".into()),
            Err(L1Error::E191("invalid deployer"))
        ));

        ex.deployed = 3;
        assert!(ex.register_outcome_deployer(&nonzero, "alpha".into()).is_ok());

        let mut sim = mk_exchange(SimAux);
        assert!(sim.register_outcome_deployer(&nonzero, "beta".into()).is_ok());
        sim.is_halted = true;
        assert!(matches!(
            sim.register_outcome_deployer(&nonzero, "beta".into()),
            Err(L1Error::E108)
        ));
    }
}
