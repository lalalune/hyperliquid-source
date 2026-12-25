// SPDX-License-Identifier: MIT
//! Effects of one block on orders and markets, as held in a list. Offsets, sizes and drop order follow the drop glue
//! at #115 0x3d84b60; the names are ours. `pad*` fields are not read by the compared functions.
use std::cell::UnsafeCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub type Address = [u8; 20];
/// The cell hides the vector's niche, as the glue tests the tag before the capacity.
pub type Rows = UnsafeCell<Option<Vec<[u64; 4]>>>;

/// A resting order (0xa8 bytes); its trigger orders are its children.
#[repr(C)]
pub struct OpenOrder {
    pub coin: String,
    pub trigger: String,
    pub children: Vec<OpenOrder>,
    pub kind: String,
    pub pad: [u64; 2],
    pub oid: u64,
    pub pad2: [u64; 2],
    pub px: f64,
    pub pad3: [u64; 3],
}

#[repr(C)]
pub struct Placed {
    pub order: OpenOrder,
    pub rows: Rows,
    pub pad: [u64; 8],
    pub keep: bool,
}

#[repr(C)]
pub struct Changed {
    pub order: OpenOrder,
    pub rows: Rows,
    pub pad: [u64; 12],
    pub pad2: u8,
    pub keep: bool,
}

pub enum OrderEffect {
    Placed(Placed),
    Changed(Changed),
    Removed(u64),
}

#[repr(C)]
pub struct Trigger {
    pub at: Option<u64>,
    pub pad: [u64; 3],
    pub rows: Rows,
    pub pad2: [u64; 9],
}
#[repr(C)]
pub struct Leg {
    pub at: Option<u64>,
    pub pad: [u64; 5],
    pub trigger: Option<Trigger>,
    pub rows: Rows,
    pub pad2: [u64; 10],
}
/// Two legs, 0x288 bytes.
#[repr(C)]
pub struct Fill(pub Leg, pub Leg, pub [u64; 7]);

pub enum Detail {
    Text(String),
    A,
    B,
}
#[repr(C)]
pub struct Notice {
    pub pad: [u64; 2],
    pub text: Vec<u8>,
    pub pad2: [u64; 10],
    pub detail: Detail,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub struct OutcomeId(pub u64);
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub struct SettledId(pub u64);
#[repr(C)]
pub struct Spec {
    pub name: String,
    pub pad: u64,
    pub text: String,
    pub pad2: u64,
    pub yes: String,
    pub no: String,
}
#[repr(C)]
pub struct Question {
    pub name: String,
    pub text: String,
    pub fallback: u64,
    pub outcomes: BTreeSet<OutcomeId>,
    pub settled: BTreeSet<SettledId>,
}
pub enum OutcomeEffect {
    Spec(Spec),
    Id(u64),
    Question(Question),
    Closed(u64),
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// 0x2c8 bytes; the tag lies in the niche of the first word of `Trade`.
pub enum Effect {
    Tick(u64),
    Order(OrderEffect),
    Notice(Notice),
    Fills(Vec<Fill>),
    Funding(Fill),
    Outcome(OutcomeEffect),
    Settle(Fill),
    Trade(Fill, [u64; 8]),
    Users(L1Map<Address, Vec<u64>>),
}

pub struct Effects {
    pub list: Vec<Effect>,
}
impl Effects {
    /// Sets the price of order `oid` in the list. With `only_kept`, entries of that order without the flag go instead.
    #[inline(never)]
    pub fn reprice(&mut self, oid: u64, only_kept: bool, px: f64) {
        self.list.retain_mut(|e| match e {
            Effect::Order(o) => {
                let (order, keep) = match o {
                    OrderEffect::Changed(c) => (&mut c.order, &c.keep),
                    OrderEffect::Placed(p) => (&mut p.order, &p.keep),
                    OrderEffect::Removed(_) => return true,
                };
                if order.oid != oid {
                    return true;
                }
                if only_kept && !*keep {
                    return false;
                }
                order.px = px;
                true
            }
            Effect::Tick(_) | Effect::Notice(_) | Effect::Fills(_) | Effect::Funding(_) | Effect::Outcome(_) => true,
            Effect::Settle(_) | Effect::Trade(..) | Effect::Users(_) => true,
        });
    }
}

/// More users of `Question`'s drop beside `Vec<Effect>::retain_mut` keep it a call, as in the node.
pub struct Questions {
    pub open: Vec<Question>,
}
impl Questions {
    #[inline(never)]
    pub fn close(&mut self, fallback: u64) {
        self.open.retain(|q| q.fallback != fallback);
    }
}
