//! Other users of the generic helpers, a build device.
use crate::l1_map::L1Map;
use crate::order_counts::{Book, OrderKey};
use crate::user::{Stats, User};
use indexmap::IndexMap;
use std::hash::{Hash, Hasher};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Id(pub [u8; 16]);
impl Hash for Id {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

#[inline(never)]
fn index_map<K: Copy + Eq + Hash, V: Default>(m: &mut IndexMap<K, V>, k: &K) {
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.insert(*k, V::default()));
    black_box(m.entry(*k).or_default());
    black_box(m.contains_key(k));
    black_box(m.swap_remove(k));
}

fn l1_map<const N: usize>(user: User)
where
    [u64; N]: Default,
{
    let m: &mut L1Map<User, [u64; N]> = black_box(None).unwrap();
    black_box(m.insert(user, [1; N]));
    black_box(m.entry(user).or_default());
}

#[inline(never)]
pub fn all(book: &mut Book, user: User, oid: u64) {
    index_map(&mut book.stats, &user);
    index_map(&mut IndexMap::<User, u64>::new(), &user);
    index_map(&mut IndexMap::<Id, [u64; 8]>::new(), &Id([1; 16]));
    l1_map::<2>(user);
    l1_map::<3>(user);
    *book.kind_ten.users.entry(user).or_default() += 1;
    book.removed.entry(user).or_default().remove(&OrderKey::Perp(oid));
    book.removed.entry(user).or_default().insert(OrderKey::Third(oid));
}
