use ext::*;
use std::hint::black_box;
pub struct Meta(pub [u64; 4]);
pub struct Reserve(pub [u64; 23]);
#[repr(C)]
pub struct State {
    pub pad0: [u64; 18],
    pub meta: Meta,
    pub pad1: [u64; 184],
    pub users: Users,
    pub pad2: [u64; 8],
    pub reserves: MapOrDeque<u64, Reserve>,
    pub pad3: [u64; 146],
    pub flagged: std::collections::BTreeSet<Address>,
}
pub struct Out { pub lend: Lend, pub health: i64 }
#[inline(never)]
pub fn summary(pos: &L1Map<u64, Row>, res: &MapOrDeque<u64, Reserve>, meta: &Meta, skip: Option<u64>) -> Result<Sums, Error> {
    black_box((pos, res, meta, skip));
    black_box(Err(Error::E3))
}
#[inline(never)]
pub fn lending_health(st: &State, user: &Address) -> Result<Out, Error> {
    let lend = st.users.get(*user).clone();
    match summary(&lend.pos, &st.reserves, &st.meta, None) {
        Ok(sums) => { let health = health(sums, user); Ok(Out { lend, health }) }
        Err(e) => Err(e),
    }
}
#[inline(never)]
pub fn other(st: &State, user: &Address, k: u64) -> Result<Sums, Error> {
    summary(&st.users.get(*user).pos, &st.reserves, &st.meta, Some(k))
}
#[inline(never)]
pub fn coll(m: std::collections::BTreeMap<u64, Row>) -> Vec<(u64, Row)> { m.into_iter().collect() }
#[inline(never)]
pub fn flag_if_unhealthy(st: &mut State, user: &Address, _prev: L1Map<u64, Row>, limit: i64) -> Result<(), Error> {
    match summary(&st.users.get(*user).pos, &st.reserves, &st.meta, None) {
        Ok(sums) => {
            let health = health(sums, user);
            if health < 0 && health < limit && *user != Address([0xbb; 20]) {
                let _ = st.flagged.insert(*user);
            }
        }
        Err(e) => return Err(e),
    }
    Ok(())
}
fn main() {
    black_box(flag_if_unhealthy as fn(&mut State, &Address, L1Map<u64, Row>, i64) -> Result<(), Error>);
    black_box(lending_health as fn(&State, &Address) -> Result<Out, Error>);
    black_box(coll(black_box(Default::default())));
    let _ = black_box(other(black_box(unsafe { &*(8usize as *const State) }), &black_box(Address([1; 20])), black_box(5)));
    let st: &State = black_box(unsafe { &*(8usize as *const State) });
    let u = black_box(Address([0; 20]));
    let r = lending_health(st, &u);
    black_box(&r);
}
