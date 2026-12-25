//! Book events of an order modification.
use crate::order::{Order, Side};
use crate::render::{render, Entry, First, Row};
use crate::state::{Books, State, User};
use std::hint::black_box;

/// Book event of 0x2c8 bytes; the payload is a stand-in.
pub struct Event { pub row: Row, pub tag: u64, pub words: [u64; 0x2c8 / 8 - 22] }
const _: [(); 0x2c8] = [(); std::mem::size_of::<Event>()];

/// The replacing order and what the caller knows about the replaced one.
pub struct Modified<'a, S> {
    pub new_oid: Option<u64>,
    pub order: &'a Order<usize>,
    pub state: &'a S,
    pub context: [u64; 2],
    pub old_oid: u64,
    pub filled: f64,
    pub user: User,
}
const _: [(); 0x58] = [(); std::mem::size_of::<Modified<crate::state::LongState>>()];

/// Describe the modified order once and rewrite or drop every pending event with that row.
#[inline(never)]
pub fn rewrite_events<S: State>(events: &mut Vec<Event>, modified: Modified<S>) {
    let Modified { context, old_oid, new_oid, filled, state, order, user } = modified;
    let oid = new_oid.unwrap_or(old_oid);
    let asset = order.asset;
    let side = order.side;
    let spot_meta = state.spot_meta();
    let row = render::<First>(
        Books::get(state.books(), asset),
        Entry { spot_meta, order: order.clone(), oid, time: state.time(), user, trigger: None, children: Vec::new() },
    );
    events.retain(|event| keep(event, &side, &context, state, &old_oid, &oid, &row, &filled, &new_oid));
}

/// Stand-in for the retain closure (0x22f22a0 in the node), which receives the same eight references in this order.
#[inline(never)]
fn keep<S>(event: &Event, side: &Side, context: &[u64; 2], state: &S, old_oid: &u64, oid: &u64, row: &Row, filled: &f64, new_oid: &Option<u64>) -> bool {
    black_box((event.tag, side, context, state as *const S, old_oid, oid, row, filled, new_oid)).0 != 1
}
