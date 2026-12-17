//! Compiler probe for #115 `0x22b6490`, `0x22b6cd0`, `0x22b7510` and `0x22b7d50`.
//!
//! Only `orders::save_orders` is claimed. Every other item is a stand-in that gives the
//! compiler the observed call, layout, destructor or codegen-unit shape.
#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod model {
    pub struct Item(pub u64);
    #[repr(C)]
    pub struct Dex { pub a: u64, pub universe: Universe, pub b: [u64; 7], pub index: usize, pub c: [u64; 151] }
    pub struct Universe(pub Box<[[u64; 4]]>);
    impl Universe { #[inline(always)] pub fn len(&self) -> usize { self.0.len() } }
    #[repr(C)]
    pub struct State {
        pub a: [u64; 19],
        pub spot: Box<[[u64; 4]]>,
        pub b: [u64; 228],
        pub first: Box<[Dex]>,
        pub c: [u64; 364],
        pub second: Box<[Dex]>,
    }
    pub struct First;
    pub struct Second;
}

pub mod file {
    /// Unit-placement filler, not node code: rustc merges its smallest codegen units, and
    /// these instantiations keep this module's unit apart from `orders`.
    #[inline(never)]
    pub fn filler<const I: usize>(v: &mut [u64; 8]) -> u64 {
        let mut t = I as u64;
        for (k, x) in v.iter_mut().enumerate() {
            *x = x.rotate_left(5).wrapping_mul(t | 1).wrapping_add(k as u64);
            if *x % 7 == I as u64 { t ^= *x } else if *x % 11 == 3 { t = t.wrapping_sub(*x) } else { t = t.rotate_right(3) }
        }
        t
    }
    use super::orders::SortedRows;
    use std::hint::black_box;

    pub trait Encode {
        fn encode(&self) -> u64;
    }
    impl<K, V> Encode for SortedRows<K, V> {
        fn encode(&self) -> u64 {
            black_box(self);
            1
        }
    }
    impl<T: Encode> Encode for &T {
        fn encode(&self) -> u64 {
            (**self).encode()
        }
    }
    impl<T: Encode> Encode for (u64, T) {
        fn encode(&self) -> u64 {
            self.0 + self.1.encode()
        }
    }
    #[inline(never)]
    #[track_caller]
    pub fn write<T: Encode>(value: &T, path: &str) -> anyhow::Result<()> {
        let caller = std::panic::Location::caller();
        if value.encode() == 5 {
            return Err(anyhow::anyhow!("{path} {caller}"));
        }
        black_box(path);
        Ok(())
    }
}

pub use myerr as error;
pub mod book {
    use super::{error::ApiError, model::*};
    use std::hint::black_box;

    /// 168-byte order core with nested child orders.
    pub struct Core { pub coin: String, pub text: String, pub children: Vec<Body>, pub words: [u64; 12] }
    /// 176-byte order body.
    #[repr(C)]
    pub struct Body { pub core: Core, pub extra: u64 }
    /// 200-byte order.
    #[repr(C)]
    pub struct Order { pub user: [u64; 3], pub body: Body }
    pub struct Sides<T>(pub [T; 2]);
    impl<T> Sides<T> {
        #[inline(always)]
        pub fn map<U>(self, mut f: impl FnMut(T) -> U) -> Sides<U> {
            let [bids, asks] = self.0;
            Sides([f(bids), f(asks)])
        }
    }
    pub struct Book { pub levels: Sides<Vec<Order>>, pub triggers: Vec<Order> }
    #[derive(Clone, Copy)]
    pub enum Asset { Perp(usize), Spot(usize) }

    pub trait Market: 'static {
        fn dexes(state: &State) -> &[Dex];
        fn name(state: &State, asset: Asset) -> String;
        fn book(state: &State, asset: Asset) -> Book;
        fn lookup(state: &State, name: &str) -> Result<Asset, ApiError>;
    }
    macro_rules! market { ($t:ident, $f:ident, $n:literal) => {
        impl Market for $t {
            #[inline(always)]
            fn dexes(state: &State) -> &[Dex] { &state.$f }
            #[inline(never)]
            fn name(state: &State, asset: Asset) -> String { black_box((state, asset, $n)); String::new() }
            #[inline(never)]
            fn book(state: &State, asset: Asset) -> Book { black_box((state, asset, $n)); Book { levels: Sides([vec![], vec![]]), triggers: vec![] } }
            #[inline(never)]
            fn lookup(state: &State, name: &str) -> Result<Asset, ApiError> { black_box((state, name, $n)); black_box(Err(ApiError::V005([0; 6]))) }
        }
    } }
    market!(First, first, 1);
    market!(Second, second, 2);

    #[inline(always)]
    pub fn assets<M: Market>(state: &State) -> impl Iterator<Item = Asset> + '_ {
        M::dexes(state).iter().flat_map(|dex| (0..dex.universe.len()).map(move |i| Asset::Perp(dex.index * 10_000 + i)))
            .chain((0..state.spot.len()).map(Asset::Spot))
    }
}

pub mod convert {
    /// Unit-placement filler, not node code: rustc merges its smallest codegen units, and
    /// these instantiations keep this module's unit apart from `orders`.
    #[inline(never)]
    pub fn filler<const I: usize>(v: &mut [u64; 8]) -> u64 {
        let mut t = I as u64;
        for (k, x) in v.iter_mut().enumerate() {
            *x = x.rotate_left(5).wrapping_mul(t | 1).wrapping_add(k as u64);
            if *x % 7 == I as u64 { t ^= *x } else if *x % 11 == 3 { t = t.wrapping_sub(*x) } else { t = t.rotate_right(3) }
        }
        t
    }
    use super::{book::*, model::*};
    pub enum Out<U> { WithUser([u64; 3], U), Bare(U) }
    #[inline(never)]
    pub fn asset_name<M: Market>(state: &State, asset: Asset) -> String { M::name(state, asset) }
    #[inline(never)]
    pub fn asset_book<M: Market>(state: &State, asset: Asset) -> Book { M::book(state, asset) }
    #[inline(never)]
    #[allow(clippy::ptr_arg)]
    pub fn asset_lookup<M: Market>(state: &State, name: &String) -> Result<Asset, super::error::ApiError> { M::lookup(state, name) }
    #[inline(never)]
    pub fn rows<U>(orders: Vec<Order>, include_users: bool, adapt: fn(Body) -> U) -> Vec<Out<U>> {
        orders.into_iter().map(|o| if include_users { Out::WithUser(o.user, adapt(o.body)) } else { Out::Bare(adapt(o.body)) }).collect()
    }
}

pub mod orders {
    use super::{book::*, convert::*, error::*, file::*, model::*};
    use std::collections::{BTreeMap, VecDeque};

    pub fn whole(body: Body) -> Body { body }
    pub fn core(body: Body) -> Core { body.core }
    pub fn whole2(mut body: Body) -> Body { body.extra ^= 1; body }
    pub fn core2(mut body: Body) -> Core { body.core.words[1] ^= 1; body.core }
    pub enum SortedRows<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    #[inline(always)]
    pub fn write_rows<T: Encode>(rows: T, height: Option<u64>, path: &str) {
        let _ = match height {
            Some(height) => write(&(height, &rows), path),
            None => write(&rows, path),
        };
    }
    impl<K: Ord, V> SortedRows<K, V> {
        #[inline(never)]
        pub fn insert(&mut self, key: K, value: V) -> Option<V> {
            if let Self::Large(map) = self {
                if map.len() < 32 {
                    let rows: Vec<(K, V)> = std::mem::take(map).into_iter().collect();
                    *self = Self::Small(rows.into());
                }
            }
            let mut found = Err(0);
            if let Self::Small(rows) = self {
                found = rows.binary_search_by(|row| row.0.cmp(&key));
                if found.is_err() && rows.len() >= 64 {
                    *self = Self::Large(std::mem::take(rows).into_iter().collect());
                }
            }
            match self {
                Self::Small(rows) => match found {
                    Ok(at) => Some(std::mem::replace(&mut rows[at].1, value)),
                    Err(at) => {
                        rows.insert(at, (key, value));
                        None
                    }
                },
                Self::Large(map) => map.insert(key, value),
            }
        }
    }
    pub enum BookRows<U> {
        WithTriggers { levels: Sides<Vec<Out<U>>>, triggers: Vec<Out<U>> },
        Levels(Sides<Vec<Out<U>>>),
    }
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn save_orders<M: Market, U>(
        state: &State,
        name: Option<String>,
        include_users: bool,
        include_trigger_orders: bool,
        height: Option<u64>,
        path: &str,
        adapt: fn(Body) -> U,
    ) {
        #[inline]
        fn check_ref(name: &String) -> Result<&String, ApiError> { if name.len() <= 100 { Ok(name) } else { Err(ApiError::V344) } }
        fn checked(name: Option<String>) -> Result<Option<String>, ApiError> { name.as_ref().map(check_ref).transpose()?; Ok(name) }
        let Some(name) = report(checked(name)) else { return };
        struct Hold { assets: Vec<Asset> }
        let assets: Vec<Asset> = match name {
            None => assets::<M>(state).collect(),
            Some(name) => {
                let Some(asset) = report(asset_lookup::<M>(state, &name)) else { return };
                vec![asset]
            }
        };
        let held = Hold { assets };
        let mut books = SortedRows::Small(VecDeque::new());
        for asset in held.assets {
            let name = asset_name::<M>(state, asset);
            let Book { levels, triggers } = asset_book::<M>(state, asset);
            let levels = levels.map(|orders| rows(orders, include_users, adapt));
            let book = if include_trigger_orders { let triggers = rows(triggers, include_users, adapt); BookRows::WithTriggers { levels, triggers } } else { BookRows::Levels(levels) };
            books.insert(name, book);
        }
        write_rows(&books, height, path);
    }
}

pub mod save {
    use super::{book::*, model::*, orders::*};

    #[inline(never)]
    pub fn drive<L: Market>(state: Box<State>, name: fn() -> Option<String>, h: Option<u64>, path: String) {
        save_orders::<L, Body>(&state, name(), true, true, h, &path, whole);
        save_orders::<L, Core>(&state, name(), true, true, h, &path, core);
        save_orders::<L, Body>(&state, name(), false, false, h, &path, whole2);
        save_orders::<L, Core>(&state, name(), false, false, h, &path, core2);
    }
}
