#![forbid(unsafe_code)]
//! Shared NV-stream execution state protected by `Arc<parking_lot::Mutex<State>>`.
use base::l1_map::L1Map;
use messages::{Address, PeerView, Stakes};
use parking_lot::Mutex;
use std::collections::BTreeSet;
use std::hint::black_box;
use std::ptr::drop_in_place;
use std::sync::{atomic::AtomicUsize, Arc};
use tokio::sync::mpsc::UnboundedSender;

#[repr(C)]
pub struct State {
    pub stakes: L1Map<u64, Stakes>,
    pub pad1: u64,
    pub rounds: L1Map<u64, BTreeSet<Address>>,
    pub pad2: [u64; 3],
    pub execution: u64,
}

impl State {
    pub fn empty() -> Self {
        Self {
            stakes: L1Map::new(),
            pad1: 0,
            rounds: L1Map::new(),
            pad2: [0; 3],
            execution: 0,
        }
    }
}

/// Keep cross-crate `Arc::drop_slow` and drop-glue symbols non-internalized in ThinLTO.
#[inline(never)]
pub fn keep_other() {
    black_box(drop_in_place::<UnboundedSender<PeerView>> as *const ());
    black_box(drop_in_place::<Arc<AtomicUsize>> as *const ());
    black_box(drop_in_place::<Arc<Mutex<State>>> as *const ());
    black_box(drop_in_place::<PeerView> as *const ());
    black_box(L1Map::<u64, BTreeSet<Address>>::entry as *const ());
    black_box(L1Map::<u64, Stakes>::entry as *const ());
    black_box(L1Map::<u64, BTreeSet<Address>>::pop_first as *const ());
    black_box(L1Map::<u64, Stakes>::pop_first as *const ());
}
