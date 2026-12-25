//! Stand-in for 0x24b7700: the view of the current validators.
use super::{Entry, State, Validators, View, near};
use bl::{Address, L1Map};
#[inline(never)]
pub(crate) fn view(v: &Validators) -> View {
    let state = v.0;
    let excluded = state.excluded.clone();
    let active = state.peers.iter().map(|(k, _)| *k).filter(|k| state.current.contains(k)).collect();
    View { excluded, active, height: state.height, enabled: state.enabled }
}
/// The entries that each peer has for one viewer. A function of another unit, so that 0x4d55e30 stays a call.
pub(crate) fn entries<'a>(state: &'a State, peer: Address) -> L1Map<Address, &'a Entry> {
    state.peers.iter().filter_map(|(k, v)| near(v, &peer).map(|v| (*k, v))).collect()
}
/// Round of the greatest row.
pub(crate) fn last<T: Ord>(rows: &[(u64, T)]) -> Option<u64> { rows.iter().max().map(|row| row.0) }
crate::bulk::steps! { s0 s1 s2 s3 s4 s5 s6 s7 s8 s9 s10 s11 s12 s13 s14 s15 s16 s17 s18 s19 s20 s21 s22 s23 s24 s25 s26 s27 s28 s29 s30 s31 s32 s33 s34 s35 s36 s37 s38 s39 s40 s41 s42 s43 s44 s45 s46 s47 s48 s49 s50 s51 s52 s53 s54 s55 s56 s57 s58 s59 s60 s61 s62 s63 s64 s65 s66 s67 s68 s69 s70 s71 s72 s73 s74 s75 s76 s77 s78 s79 }
