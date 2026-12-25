//! Per-user rows of 64 bytes: 48 zero bytes, the epoch and three small tags.
//! Three field spellings of the same layout keep the instances of the map apart.
#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use indexmap::IndexMap;

pub type User = [u8; 20];

pub trait Row: Default {
    fn time(&self) -> i64;
    fn mark(&mut self) -> bool;
}

macro_rules! row {
    ($name:ident { $($f:ident : $t:ty),* } { $($g:ident : $u:ty),* }) => {
        #[derive(Clone, Debug, Default)]
        pub struct $name {
            $(pub $f: $t,)*
            pub since: NaiveDateTime,
            $(pub $g: $u,)*
            pub flag: bool,
            pub mode: Option<bool>,
            pub last: u8,
        }
        impl Row for $name {
            fn time(&self) -> i64 {
                self.since.and_utc().timestamp()
            }
            fn mark(&mut self) -> bool {
                std::mem::replace(&mut self.flag, true)
            }
        }
    };
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Pair {
    pub a: u64,
    pub b: u64,
}
#[derive(Clone, Copy, Debug, Default)]
pub struct Four {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u64,
}

row!(Arrays { a: [u64; 4] } { b: [u64; 2] });
row!(Pairs { a: Pair, b: Pair } { c: Pair });
row!(Fours { a: Four } { b: Pair });

/// Instantiates the growth paths of the map in this crate.
#[inline(never)]
fn put<R: Row>(m: &mut IndexMap<User, R>, k: User) {
    m.insert(k, R::default());
}

pub fn grow(k: User) {
    fn one<R: Row>(k: User) {
        let mut m = IndexMap::<User, R>::new();
        put(&mut m, k);
        std::hint::black_box(&mut m);
    }
    one::<Arrays>(k);
    one::<Pairs>(k);
    one::<Fours>(k);
}
