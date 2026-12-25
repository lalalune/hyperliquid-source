//! RE-007 #3916. Layout and split adapted from the MIT RE-006-node115-user-order-lookup harness.
//! Only the predicate is compared. Unread order fields are layout witnesses.
#![forbid(unsafe_code)]
#[path = "../../../src/node115-risk-position-readers/main.rs"]
pub mod reader;
pub use reader::{user_szi, Clearinghouse};
pub type User = [u8; 20];

#[repr(u32)]
pub enum Kind {
    A,
    B,
}

#[repr(C)]
pub struct Order {
    pub kind: Kind,
    pub p0: [u32; 43],
    pub b0: u64,
    pub p1: [u64; 3],
    pub p2: u16,
    pub d2: bool,
    pub p3: [u8; 13],
    pub e0: u64,
    pub p4: u64,
    pub f0: u64,
    pub user: User,
    pub p5: u32,
}

pub enum Entry {
    Vacant(usize),
    Occupied(Order),
}
type Ids = indexmap::IndexMap<u64, usize, rustc_hash::FxBuildHasher>;
#[inline]
fn position_side(asset: usize, state: &Clearinghouse, user: User, side: bool) -> (i64, bool) {
    let size = user_szi(state, &user, asset);
    (size, side)
}

#[inline(never)]
pub fn split(
    ids: &Ids,
    slab: &Vec<Entry>,
    a: &[u64],
    b: &[u64],
    asset: &usize,
    state: &Clearinghouse,
    user: &User,
    rest: &mut Vec<u64>,
) -> Vec<u64> {
    let keep = |&oid: &u64| {
        let Some(&i) = ids.get(&oid) else {
            return false;
        };
        let Some(Entry::Occupied(o)) = slab.get(i) else {
            return false;
        };
        let (size, side) = position_side(*asset, state, *user, o.d2);
        if size != 0 && !(side ^ (size > 0)) {
            return true;
        }
        rest.push(oid);
        false
    };
    a.iter().chain(b).copied().filter(keep).collect()
}
