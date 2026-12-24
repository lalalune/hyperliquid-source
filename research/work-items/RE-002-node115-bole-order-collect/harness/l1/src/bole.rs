pub mod node {
#[derive(Clone, Copy)]
pub struct Time(pub u32, pub u32, pub u32);

#[derive(Clone, Copy)]
pub struct Address(pub [u8; 20]);

#[derive(Clone, Copy)]
pub enum Side {
    Ask,
    Bid,
}

/// Only the discriminant of the last variant is observed.
#[repr(C, u64)]
#[derive(Clone, Copy)]
pub enum Kind {
    A([u64; 16]),
    B,
    C,
}

#[repr(C)]
pub struct OrderInfo {
    pub a: Option<(u64, u64)>,
    pub b: Option<u64>,
    pub c: Option<u64>,
    pub kind: Kind,
    pub e: Option<(String, [u64; 4])>,
    pub oid: u64,
    pub user: Address,
    pub client_id: Option<[u8; 16]>,
}

#[repr(C)]
pub struct Placed {
    pub out: crate::bole_out::Outcome,
    pub unused: u64,
}

#[repr(C)]
pub struct Token {
    pub a: [u64; 10],
    pub spots: Vec<u64>,
    pub b: [u64; 30],
}

#[repr(C)]
pub struct Spot {
    pub base: u64,
    pub quote: u64,
    pub rest: [u64; 2],
}

#[repr(C)]
pub struct SpotMeta {
    pub spots: Vec<Spot>,
    pub tokens: Vec<Token>,
}

/// Stand-in for the callee behind the slot 0x64e7f30.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
#[track_caller]
pub fn place_order(
    spot: usize,
    time: Time,
    side: Side,
    limit: u64,
    size: u64,
    infos: [OrderInfo; 2],
    meta: &SpotMeta,
) -> Option<Placed> {
    let caller = std::panic::Location::caller();
    std::hint::black_box((spot, &time, side as u8, limit, size, &infos, meta, caller));
    None
}
}
pub mod map {
    use std::collections::{BTreeMap, VecDeque};

    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }

    impl<K: Ord, V> L1Map<K, V> {
        pub fn get(&self, key: &K) -> Option<&V> {
            match self {
                Self::Small(rows) => rows
                    .binary_search_by(|(k, _)| k.cmp(key))
                    .ok()
                    .and_then(|i| rows.get(i).map(|(_, v)| v)),
                Self::Large(tree) => tree.get(key),
            }
        }

        pub fn add(&mut self, key: K, value: V) {
            match self {
                Self::Small(rows) => {
                    let at = rows.partition_point(|(k, _)| *k < key);
                    rows.insert(at, (key, value));
                }
                Self::Large(tree) => drop(tree.insert(key, value)),
            }
        }

        pub fn take(&mut self, key: &K) -> Option<V> {
            match self {
                Self::Small(rows) => {
                    let at = rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                    rows.remove(at).map(|(_, v)| v)
                }
                Self::Large(tree) => tree.remove(key),
            }
        }
    }
}

/// Code around the body. rustc merges small codegen units, so the modules need
/// some size of their own for the map calls to cross a unit boundary.
pub mod around {
    use crate::bole::map::L1Map;

    macro_rules! users {
        ($($name:ident $n:literal)*) => { $(pub fn $name(m: &mut L1Map<u64, [u64; $n]>, k: u64) -> Option<u64> {
            m.add(k, [k; $n]);
            m.take(&k).map(|v| v[0])
        })* };
    }
    users!(w1 1 w2 2 w3 3 w4 4 w5 5 w6 6);
}

pub mod order {
    use crate::bole::map::L1Map;
    use crate::bole::node::{place_order, Address, Kind, OrderInfo, Side, SpotMeta, Time};

    #[repr(C)]
    pub struct Row {
        a: [u64; 2],
        price: u64,
        b: [u64; 19],
    }

    #[repr(C)]
    pub struct State {
        a: [u64; 7],
        next_oid: u64,
        b: [u64; 10],
        meta: SpotMeta,
        c: [u64; 193],
        rows: L1Map<u64, Row>,
    }

    pub use crate::bole_out::Outcome;

    pub struct Context<'a> {
        state: &'a mut State,
        user: &'a Address,
        time: &'a Time,
    }

    fn info(oid: u64, user: Address) -> OrderInfo {
        OrderInfo { a: None, b: None, c: None, kind: Kind::C, e: None, oid, user, client_id: None }
    }

    fn rounded(x: f64) -> u64 {
        let x = x.round().max(0.0);
        let x = if x.is_finite() { if x > u64::MAX as f64 { u64::MAX as f64 } else { x } } else { 0.0 };
        x as u64
    }

    /// First spot pair of the token that is quoted in token 0.
    fn quoted_in_zero(meta: &SpotMeta, token: u64) -> Option<u64> {
        let mut spots = meta.tokens.get(token as usize).unwrap().spots.iter().copied();
        spots.find(|&s| meta.spots[s as usize].quote == 0)
    }

    #[inline(never)]
    pub fn order_token(cx: &mut &mut Context, (token, size, factor): (u64, u64, f64)) -> Option<Outcome> {
        if token == 0 {
            return None;
        }
        let state = &mut *cx.state;
        let meta = &state.meta;
        let spot = quoted_in_zero(meta, token)?;
        let row = state.rows.get(&{ token })?;
        let oid = state.next_oid;
        state.next_oid = oid.saturating_add(1);
        let infos = [info(oid, Address([0xbb; 20])), info(oid, *cx.user)];
        let shift = factor - 1.0;
        let price = row.price;
        let limit = rounded(price as f64 * (1.0 + shift)).max(1);
        match place_order(spot as usize, *cx.time, Side::Bid, limit, size, infos, meta) {
            Some(placed) => Some(Outcome { price, ..placed.out }),
            None => None,
        }
    }

    fn collect_orders(cx: Context, items: Vec<(u64, u64, f64)>) -> Vec<Outcome> {
        let Context { state, user, time } = cx;
        items
            .into_iter()
            .filter_map(move |(token, size, factor)| {
                if token == 0 {
                    return None;
                }
                let state = &mut *state;
                let meta = &state.meta;
                let spot = quoted_in_zero(meta, token)?;
                let row = state.rows.get(&{ token })?;
                let oid = state.next_oid;
                state.next_oid = oid.saturating_add(1);
                let infos = [info(oid, Address([0xbb; 20])), info(oid, *user)];
                let shift = factor - 1.0;
                let price = row.price;
                let limit = rounded(price as f64 * (1.0 + shift)).max(1);
                match place_order(spot as usize, *time, Side::Bid, limit, size, infos, meta) {
                    Some(placed) => Some(Outcome { price, ..placed.out }),
                    None => None,
                }
            })
            .collect()
    }

    pub fn order_a<'a>(state: &'a mut State, user: &'a Address, time: &'a Time, items: Vec<(u64, u64, f64)>) -> Vec<Outcome> {
        collect_orders(Context { state, user, time }, items)
    }

    pub fn order_b<'a>(state: &'a mut State, user: &'a Address, time: &'a Time, items: Vec<(u64, u64, f64)>) -> Vec<Outcome> {
        collect_orders(Context { state, user, time }, items)
    }
}

pub fn anchor() {
    std::hint::black_box(order::order_a as fn(&mut order::State, &node::Address, &node::Time, Vec<(u64, u64, f64)>) -> Vec<order::Outcome>);
    std::hint::black_box(order::order_b as fn(&mut order::State, &node::Address, &node::Time, Vec<(u64, u64, f64)>) -> Vec<order::Outcome>);
}
