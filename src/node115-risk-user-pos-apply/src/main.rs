use indexmap::IndexMap;
use std::collections::{BTreeMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::hint::black_box;
use std::sync::LazyLock;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, Default)]
pub struct User(pub [u8; 20]);
impl User {
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
impl PartialEq for User {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}
impl Eq for User {}
impl Hash for User {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
        let _ = state.finish();
    }
}

pub mod l1 {
    use super::*;
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }
}

}
pub use l1::L1Map;

#[derive(Default)]
pub struct Pos {
    pub tag: u32,
    pub lev: u32,
    pub raw: u64,
    pub szi: u64,
    pub rest: [u64; 5],
}

#[derive(Default)]
pub struct UserState {
    pub positions: L1Map<u64, Pos>,
    pub rest: [u64; 11],
}

pub static EMPTY_USER: LazyLock<UserState> = LazyLock::new(UserState::default);

pub struct Lev {
    pub tag: u32,
    pub lev: u32,
    pub a: u64,
    pub b: u64,
}

#[inline(never)]
pub fn default_lev(asset: u64, ch: &Ch) -> Lev {
    Lev { tag: 0, lev: (asset as u32) ^ (ch.pad[0] as u32), a: black_box(1), b: 2 }
}

pub struct Row {
    pub w: [u64; 4],
    pub mark: u64,
    pub z: [u64; 7],
}

#[repr(C)]
pub struct Args {
    pub asset: u64,
    pub y: u64,
    pub szi: u64,
    pub x: u64,
    pub mark: u64,
    pub user: User,
    pub lev: u32,
    pub flag: bool,
    pub done: bool,
}

#[repr(C)]
pub struct Sink {
    pub v: Vec<u64>,
    pub w: [u64; 17],
}
impl Sink {
    #[inline(never)]
    pub fn push(&mut self, a: Args) {
        self.v.push(a.asset ^ a.y ^ a.szi ^ a.x ^ a.mark ^ a.lev as u64 ^ a.flag as u64 ^ a.done as u64 ^ a.user.0[3] as u64);
    }
}

pub mod users {
    use super::*;
pub struct Users(pub IndexMap<User, UserState>);
impl Users {
    #[inline(never)]
    pub fn get(&self, user: User) -> Option<&UserState> {
        self.0.get(&user)
    }
}

}
pub use users::Users;

#[repr(C)]
#[repr(C)]
pub struct Ch {
    pub pad: [u64; 12],
    pub users: Users,
    pub sink: Sink,
    pub px: Vec<Row>,
}

pub mod ops {
    use super::*;

    #[inline(never)]
    pub fn p1(s: &UserState, a: u64) -> u64 { s.positions.get(&a).map_or(1, |p| p.raw) }
    #[inline(never)]
    pub fn p2(s: &UserState, a: u64) -> u64 { s.positions.get(&a).map_or(2, |p| p.szi) }
    #[inline(never)]
    pub fn p3(s: &UserState, a: u64) -> u32 { s.positions.get(&a).map_or(3, |p| p.lev) }
impl Ch {
    #[inline(never)]
    pub fn apply(&mut self, asset: u64, user: &User, flag: bool, x: u64, y: u64) {
        let st = self.users.get(*user).unwrap_or(&EMPTY_USER);
        let (lev, szi) = match st.positions.get(&asset) {
            Some(p) => (p.lev, p.szi),
            None => (default_lev(asset, self).lev, 0),
        };
        let mark = self.px[(asset % 10000) as usize].mark;
        self.sink.push(Args { asset, y, szi, x, mark, user: *user, lev, flag, done: false });
    }
}


}

pub mod other {
    use super::*;
    #[inline(never)]
    pub fn o1<'a>(ch: &'a Ch, u: &User) -> Option<&'a UserState> { ch.users.0.get(u) }
    #[inline(never)]
    pub fn o2(ch: &Ch, u: &User, a: u64) -> u64 { ch.users.0.get(u).and_then(|s| s.positions.get(&a)).map_or(7, |p| p.raw) }
    #[inline(never)]
    pub fn o3(s: &UserState, a: u64) -> u64 { s.positions.get(&a).map_or(9, |p| p.szi) + s.positions.get(&(a + 1)).map_or(9, |p| p.raw) }
    #[inline(never)]
    pub fn o4(ch: &Ch, u: &User) -> bool { ch.users.0.get(u).is_some() }
}

fn main() {
    black_box(ops::p1 as fn(&_, u64) -> u64); black_box(ops::p2 as fn(&_, u64) -> u64); black_box(ops::p3 as fn(&_, u64) -> u32);
    black_box(other::o1 as for<'a, 'b> fn(&'a Ch, &'b User) -> Option<&'a UserState>); black_box(other::o2 as fn(&_, &_, u64) -> u64); black_box(other::o3 as fn(&_, u64) -> u64); black_box(other::o4 as fn(&_, &_) -> bool);
    let mut ch = Ch {
        pad: [0; 12],
        users: Users(IndexMap::new()),
        sink: Sink { v: Vec::new(), w: [0; 17] },
        px: (0..3).map(|i| Row { w: [0; 4], mark: i, z: [0; 7] }).collect(),
    };
    ch.users.0.insert(User([1; 20]), UserState::default());
    let u = black_box(User([1; 20]));
    ch.apply(black_box(1), &u, black_box(true), 3, 4);
    let mut m = IndexMap::<User, u64>::new();
    m.insert(u, 5);
    black_box(m.get(&black_box(u)));
    println!("{:?}", ch.sink.v);
}
