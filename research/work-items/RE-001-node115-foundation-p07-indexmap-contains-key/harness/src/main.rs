use indexmap::IndexMap;
use std::hint::black_box;
use std::hash::{Hash, Hasher};
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct User(pub [u8; 20]);
impl Hash for User { fn hash<S: Hasher>(&self, h: &mut S) { h.write(&self.0); } }
#[derive(Clone, Copy, Default, Debug)]
pub struct Val(pub [u64; 8]);
pub mod usea {
    use super::*;
    #[inline(never)]
    pub fn ex(m: &mut IndexMap<User, Val>, k: &User) {
        black_box(m.get(black_box(k)));
        black_box(m.get_mut(black_box(k)));
        black_box(m.get_full(k));
        black_box(m.get_index_of(k));
    }
}
pub mod useb {
    use super::*;
    #[inline(never)] pub fn ck(m: &IndexMap<User, Val>, k: &User) -> bool { m.contains_key(k) }
}
fn main() {
    let mut m: IndexMap<User, Val> = IndexMap::new();
    for i in 0..black_box(5u8) { m.insert(User([i; 20]), Val::default()); }
    let k = black_box(User([1; 20]));
    black_box(useb::ck(black_box(&m), &k));
    usea::ex(&mut m, &k);
}
