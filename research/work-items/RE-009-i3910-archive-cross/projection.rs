// Storage-owned projections from RE-004-event-route-115, forward.rs.
// The wire conversion remains opaque, following the RE-011 field writer exercise.
use crate::evm::{BlockAndReceipts as Block, SealedBlockWire};
use crate::row::{self, Archive, Place, Tracked};
use chrono::{DateTime, Utc};
use std::cell::Cell;
use std::hint::black_box;
use std::mem::{offset_of, size_of};
use std::sync::atomic::{AtomicU64, Ordering};
type Hash = [u8; 32];

#[derive(Clone)]
#[repr(C)]
pub struct TransactionRecord(pub [u8; 336]);

#[repr(C)]
pub struct NodeBlock {
    before: [u64; 68],
    pub height: u64,
    meta: [u64; 27],
    state: AtomicU64,
    flag: u8,
    hash: Cell<Hash>,
    txs: Vec<TransactionRecord>,
    tail: [u64; 6],
}
impl Clone for NodeBlock {
    fn clone(&self) -> Self {
        Self {
            before: self.before,
            height: self.height,
            meta: self.meta,
            state: AtomicU64::new(self.state.load(Ordering::Relaxed)),
            flag: self.flag,
            hash: self.hash.clone(),
            txs: self.txs.clone(),
            tail: self.tail,
        }
    }
}
impl From<NodeBlock> for SealedBlockWire {
    #[inline(never)]
    fn from(b: NodeBlock) -> Self {
        black_box(b);
        black_box(None::<SealedBlockWire>).unwrap()
    }
}

#[repr(C)]
pub struct Store {
    items: Tracked<Hash, (), Place>,
    heights: Tracked<Hash, (), u64>,
    blocks: Archive,
    sink: [u64; 22],
}
const _: () = {
    assert!(size_of::<NodeBlock>() == 888);
    assert!(size_of::<Block>() == 992);
    assert!(offset_of!(Block, block.0.height) == 544);
    assert!(offset_of!(Block, block.0.state) == 768);
    assert!(offset_of!(Block, block.0.hash) == 777);
    assert!(offset_of!(Block, block.0.txs) == 816);
    assert!(offset_of!(Block, receipts) == 888);
    assert!(offset_of!(Block, system_txs) == 912);
    assert!(offset_of!(Block, read_precompile_calls) == 936);
    assert!(size_of::<TransactionRecord>() == 336);
    assert!(size_of::<Store>() == 920);
    assert!(offset_of!(Store, heights) == 248);
    assert!(offset_of!(Store, blocks) == 496);
    assert!(offset_of!(Store, sink) == 744);
};

#[repr(C)]
struct Borrowed<'a> {
    time: DateTime<Utc>,
    event: &'a Block,
}
#[inline(never)]
fn send(w: &mut [u64; 22], t: &DateTime<Utc>, b: Borrowed<'_>) {
    black_box((|_: &mut [u64; 22], _: &DateTime<Utc>, _: Borrowed<'_>| {}) as fn(_, _, _))(w, t, b);
}
#[inline(never)]
#[cold]
fn cache(state: &AtomicU64, e: &Block) {
    black_box((|_: &AtomicU64, _: &Block| {}) as fn(_, _))(state, e);
}
#[inline(never)]
fn resolve(t: &TransactionRecord) -> &Hash {
    black_box(
        (|t: &TransactionRecord| t.0[..32].try_into().unwrap()) as fn(&TransactionRecord) -> &Hash,
    )(t)
}
#[inline(always)]
fn observe(s: &mut Store, e: &Block) {
    if s.sink[0] != 1 << 63 {
        let now = Utc::now();
        send(
            &mut s.sink,
            &now,
            Borrowed {
                time: now,
                event: e,
            },
        );
    }
}
#[no_mangle]
pub fn route(s: &mut Store, e: Block) {
    observe(s, &e);
    let id = e.height();
    if e.block.0.state.load(Ordering::Acquire) != 2 {
        cache(&e.block.0.state, &e);
    }
    let hash = e.block.0.hash.get();
    row::put_height(&mut s.heights, std::iter::once((hash, (), &id)));
    for (n, t) in e.block.0.txs.iter().enumerate() {
        row::put_place(
            &mut s.items,
            std::iter::once((
                *resolve(t),
                (),
                &Place {
                    block_number: id,
                    index: n as u64,
                },
            )),
        );
    }
    row::put_block(&mut s.blocks, e);
}
