#![allow(unused)]
use indexmap::IndexMap;
use std::hash::{BuildHasher, Hash, RandomState};
use std::hint::black_box;
use crate::exch;
#[inline]
fn look<K: Hash + Eq, V, S: BuildHasher>(m: &mut IndexMap<K, V, S>, k: &K) {
    black_box(m.get(k)); black_box(m.contains_key(k)); black_box(m.get_index_of(k)); black_box(m.swap_remove(k));
}
macro_rules! lk { ($name:ident, $k:ty, $v:ty) => {
    #[inline(never)] pub fn $name(m: &mut IndexMap<$k, $v, RandomState>, k: &$k) { look(m, k) }
} }
lk!(l_cloid_oid, exch::Cloid, crate::Oid);
lk!(l_user_u64, crate::User, u64);
lk!(l_user_user, crate::User, crate::User);
lk!(l_addr_user, crate::Address, crate::User);
lk!(l_out_q, exch::Outcome, exch::Question);
lk!(l_out_os, exch::Outcome, exch::OutcomeSpec);
lk!(l_so_sos, exch::SettledOutcome, exch::SettledOutcomeSpec);
lk!(l_so_sq, exch::SettledOutcome, exch::SettledQuestion);
lk!(l_sq_sqs, exch::SettledQuestion, exch::SettledQuestionSpec);
lk!(l_q_qs, exch::Question, exch::QuestionSpec);
lk!(l_tok_out, crate::Token, exch::Outcome);
lk!(l_perp_f64, exch::Perp, f64);
lk!(l_perp_ntl, exch::Perp, crate::Ntl);
lk!(l_perp_pd, exch::Perp, crate::book::PerpData);
lk!(l_user_ma, crate::User, crate::agents::MainAgent);
lk!(l_user_pgp, crate::User, exch::PriorityGasPaid);
lk!(l_user_fus, crate::User, crate::book::FeeUserState);
lk!(l_addr_ns, crate::Address, crate::trackers::NonceSetDe);
lk!(l_user_vsub, crate::User, Vec<crate::records::SubAccount>);
lk!(l_user_uct, crate::User, exch::UserCloidTracker);
lk!(l_bole_bltp, exch::BoleToken, exch::BackstopLiquidatorTokenParams);
lk!(l_user_ud, crate::User, crate::book::UserData);
lk!(l_user_str, crate::User, String);
lk!(l_user_sus, crate::User, crate::book::SpotUserState);
lk!(l_user_vea, crate::User, Vec<crate::agents::ExtraAgent>);
lk!(l_user_at, crate::User, (crate::Address, crate::Time));
lk!(l_addr_nsv, crate::Address, crate::trackers::NonceSetV);
lk!(l_user_ac, crate::User, exch::AbstractionCounters);
lk!(l_us_h3, usize, crate::trackers::Hip3DeployerFeeState);
lk!(l_user_pus, crate::User, crate::book::PerpUserState);
pub fn all() {
    macro_rules! go { ($f:ident) => { black_box($f as *const ()); } }
    go!(l_cloid_oid); go!(l_user_u64); go!(l_user_user); go!(l_addr_user); go!(l_out_q); go!(l_out_os); go!(l_so_sos); go!(l_so_sq);
    go!(l_sq_sqs); go!(l_q_qs); go!(l_tok_out); go!(l_perp_f64); go!(l_perp_ntl); go!(l_perp_pd); go!(l_user_ma); go!(l_user_pgp);
    go!(l_user_fus); go!(l_addr_ns); go!(l_user_vsub); go!(l_user_uct); go!(l_bole_bltp); go!(l_user_ud); go!(l_user_str); go!(l_user_sus); go!(l_user_vea); go!(l_user_at); go!(l_user_pus); go!(l_addr_nsv); go!(l_user_ac); go!(l_us_h3);
}
