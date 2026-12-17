//! Adding and removing resting orders in the margin index.
use crate::account::{Account, AssetMap, Held};
use crate::meta::Meta;
use limits::{limits, Kind, User};
use std::collections::VecDeque;
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::LazyLock;

/// A price in fixed point. Only its niche is used here.
pub type Px = NonZeroU64;

#[repr(C)]
pub struct Users {
    pub rows: Vec<Account>,
    pub rest: [u64; 6],
}

impl Users {
    #[inline(never)]
    pub fn get(&self, user: &User) -> Option<&Account> {
        black_box(user);
        self.rows.get(black_box(0))
    }
}

#[repr(C)]
pub struct OracleRow {
    pub prefix: [u64; 4],
    pub mark: Px,
    pub suffix: [u64; 7],
}

#[repr(C)]
pub struct Index {
    pub words: [u64; 20],
}

impl Index {
    #[inline(never)]
    pub fn apply(&mut self, row: &Row) {
        black_box(&mut *self);
        black_box(row);
    }
}

#[repr(C)]
pub struct State {
    pub meta: Meta,
    pub users: Users,
    pub index: Index,
    pub oracle: Vec<OracleRow>,
}

pub struct Order {
    pub user: User,
    pub side: bool,
    pub limit: Px,
    pub size: u64,
    pub requested: u64,
    pub reduce_only: bool,
}

pub struct Row {
    pub asset: u64,
    pub user: User,
    pub side: bool,
    pub limit: Px,
    pub requested: u64,
    pub size: i64,
    pub leverage: u32,
    pub mark: Px,
    pub add: bool,
}

/// Only variants 3, 4 and 27 are returned here. `Text` holds the niche.
#[rustfmt::skip]
pub enum Status {
    V0, V1, V2, OverMargin, OverLimit, V5, V6, V7, V8, V9, V10, V11, V12, V13,
    V14, V15, V16, V17, V18, V19, V20, V21, V22, V23, V24, V25, V26, Resting,
    Text(String),
}

static NO_ACCOUNT: LazyLock<Account> = LazyLock::new(|| Account {
    positions: AssetMap::Flat(VecDeque::new()),
    rest: black_box([0; 11]),
});

/// The product, if it is below `i64::MAX`.
#[inline(always)]
fn product(a: u64, b: u64) -> Option<u64> {
    let value = a.checked_mul(b)?;
    if value >= i64::MAX as u64 {
        None
    } else {
        Some(value)
    }
}

impl State {
    #[inline(always)]
    fn held(&self, user: User, asset: u64) -> Held {
        let account = self.users.get(&user).unwrap_or(&NO_ACCOUNT);
        account.position(asset, &self.meta)
    }
}

/// Removes an order, with the position and mark at that moment.
#[inline(never)]
pub fn release(state: &mut State, asset: u64, user: &User, side: bool, limit: Px, requested: u64) {
    let held = state.held(*user, asset);
    state.index.apply(&Row {
        asset,
        user: *user,
        side,
        limit,
        requested,
        size: held.size,
        leverage: held.leverage,
        mark: state.oracle[(asset % 10_000) as usize].mark,
        add: false,
    });
}

#[inline(never)]
pub fn rest(state: &mut State, asset: u64, order: &Order) -> Status {
    let Order {
        user,
        side,
        limit,
        size,
        requested,
        reduce_only,
    } = *order;
    let (first, second) = limits(
        &*state,
        asset,
        &order.user,
        side,
        limit.get(),
        &Kind::Rest { reduce_only, size },
        0.0,
        None,
    );
    let mark = state.oracle[..][(asset % 10_000) as usize].mark;
    let covers = |quantity: u64| {
        if reduce_only & (quantity >= size) {
            return true;
        }
        let Some(held) = product(mark.get(), quantity) else {
            return false;
        };
        let Some(needed) = product(limit.get(), size) else {
            return false;
        };
        held >= needed
    };
    if covers(first) {
        {
            let key = order.user;
            let account = state.users.get(&key).unwrap_or(&NO_ACCOUNT);
            let held = account.position(asset, &state.meta);
            state.index.apply(&Row {
                asset,
                user,
                side,
                limit,
                requested,
                size: held.size,
                leverage: held.leverage,
                mark,
                add: true,
            });
        }
        Status::Resting
    } else if covers(second) {
        Status::OverLimit
    } else {
        Status::OverMargin
    }
}
