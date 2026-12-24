//! Other users of the same collections. In #115 their helpers have many callers and stay out of line. These
//! functions are a build device and claim nothing about the node.
use base::L1Map;
use l1::User;
use l1::exchange::Exchange;
use std::collections::BTreeSet;

#[inline(never)]
fn find_user<V>(map: &mut L1Map<User, V>, x: &User) -> usize {
    let L1Map::Small(rows) = map else { return 0 };
    let a = rows.binary_search_by(|(k, _)| k.cmp(x)).unwrap_or(1);
    rows.binary_search_by(|(k, _)| k.cmp(&rows[a].0))
        .unwrap_or(2)
}

#[inline(never)]
fn find<V>(map: &mut L1Map<usize, V>, x: usize) -> usize {
    let L1Map::Small(rows) = map else { return 0 };
    let a = rows.binary_search_by(|(k, _)| k.cmp(&x)).unwrap_or(1);
    rows.binary_search_by(|(k, _)| k.cmp(&(a + x))).unwrap_or(2)
}

#[inline(never)]
fn eat(set: &mut BTreeSet<User>, x: usize) -> Vec<User> {
    println!("{}", set.len() + x);
    std::mem::take(set).into_iter().collect()
}

#[inline(never)]
fn copy(x: &[usize]) -> Vec<usize> {
    x.iter().copied().collect()
}

pub fn run<P>(e: &mut Exchange<P>, x: usize) {
    println!("{}", find(&mut e.spot.meta.flags, x));
    println!("{}", find(&mut e.spot.genesis, x));
    println!("{}", find_user(&mut e.links, &User([4; 20])));
    println!(
        "{:?} {:?}",
        copy(&e.spot.meta.tokens[x].spots),
        copy(&e.spot.meta.spots[x].tokens)
    );
    println!(
        "{:?}",
        eat(e.spot.meta.tokens[x].frozen.as_mut().unwrap(), x)
    );
    println!("{}", find(&mut e.spot.users[x].balances, x));
}
