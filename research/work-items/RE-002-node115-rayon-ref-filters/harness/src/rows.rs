//! The collects. Row sizes, offsets and comparisons come from the node; names are descriptive.
use super::*;
pub use user_state::User;

/// 88 bytes; two of its maps have their lengths at +0x38 and +0x50.
#[repr(C)]
pub struct Orders { pub r: [u64; 5], pub b: [u64; 3], pub u: [u64; 3] }
impl Orders {
    #[inline]
    pub fn is_empty(&self) -> bool { self.u[2] == 0 && self.b[2] == 0 }
}
/// Users whose two order maps are empty.
#[inline(never)]
pub fn empty_users(rows: &[(User, Orders)]) -> BTreeSet<User> {
    let refs: Vec<(&User, &Orders)> = rows.iter().map(|(k, v)| (k, v)).collect();
    refs.into_par_iter().filter_map(|(user, o)| if o.is_empty() { Some(*user) } else { None }).collect()
}
#[inline(never)]
pub fn empty_users_2(rows: &[(User, Orders)], set: &mut BTreeSet<User>) {
    let refs: Vec<(&User, &Orders)> = rows.iter().map(|(k, v)| (k, v)).collect();
    set.par_extend(refs.into_par_iter().filter_map(|(user, o)| if o.is_empty() { Some(*user) } else { None }));
}
#[inline(never)]
pub fn heavy(x: u64) -> u64 { crate::glue::for_rows(x) }
