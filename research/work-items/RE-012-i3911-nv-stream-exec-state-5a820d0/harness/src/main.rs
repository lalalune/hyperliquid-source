#![forbid(unsafe_code)]
//! Clean-room reconstruction of node #115 `0x5a820d0..0x5a82666` (`1,430 B`):
//! `nv_stream_apply_execution_state` async task future (`node/src/nv_stream.rs:183:93`
//! awaiting `net_utils/src/channel.rs:97:47` `Receiver<PeerView>::recv`).

use base::l1_map::L1Map;
use messages::{Address, PeerView, Stakes};
use net::Receiver;
use parking_lot::Mutex;
use state_crate::State;
use std::collections::BTreeSet;
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::Arc;

#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn merge_rounds(
    history: &mut L1Map<u64, BTreeSet<Address>>,
    updates: &[(u64, BTreeSet<Address>)],
) {
    for (round, value) in updates {
        history.entry(*round).or_insert(value.clone());
    }
    while history.len() > 30 {
        history.pop_first();
    }
}

#[inline(never)]
pub fn merge_stakes(history: &mut L1Map<u64, Stakes>, updates: &[(u64, Stakes)]) {
    for (round, value) in updates {
        history.entry(*round).or_insert(value.clone());
    }
    while history.len() > 30 {
        history.pop_first();
    }
}

fn apply_update(state: &mut State, update: &PeerView) {
    merge_rounds(&mut state.rounds, &update.rounds);
    merge_stakes(&mut state.stakes, &update.stakes);
    if update.execution >= state.execution {
        state.execution = update.execution;
    }
}

#[inline(never)]
pub fn spawn_boxed(name: Option<&'static str>, fut: Pin<Box<dyn Future<Output = ()> + Send>>) {
    let _ = black_box((name, fut));
}

#[inline(never)]
pub fn launch(mut rx: Receiver<PeerView>, state: Arc<Mutex<State>>, named: bool) {
    let f = Box::pin(async move {
        while let Some(update) = rx.recv().await {
            let mut guard = state.lock();
            apply_update(&mut guard, &update);
            drop(guard);
        }
    });
    spawn_boxed(named.then_some("nv_stream_apply_execution_state"), f);
}

fn main() {
    black_box(launch as *const ());
    black_box(merge_rounds as *const ());
    black_box(merge_stakes as *const ());
    state_crate::keep_other();
}

#[cfg(test)]
mod tests {
    use super::*;
    use net::unbounded;
    use std::sync::atomic::Ordering::Relaxed;

    fn make_update(round: u64, addr_byte: u8, execution: u64) -> PeerView {
        let mut set = BTreeSet::new();
        set.insert([addr_byte; 20]);
        let mut weights = L1Map::new();
        weights.insert([addr_byte; 20], round * 10);
        let stakes = Stakes {
            weights,
            jailed: set.clone(),
        };
        PeerView {
            rounds: vec![(round, set)],
            stakes: vec![(round, stakes)],
            jailed: BTreeSet::new(),
            current: None,
            known: BTreeSet::new(),
            pad: [0; 2],
            execution,
            active: BTreeSet::new(),
        }
    }

    #[test]
    fn peer_view_and_state_layouts_match_node115() {
        assert_eq!(std::mem::size_of::<PeerView>(), 176);
        assert_eq!(std::mem::size_of::<Option<PeerView>>(), 176);
        assert_eq!(std::mem::size_of::<Receiver<PeerView>>(), 32);
        assert_eq!(std::mem::offset_of!(PeerView, rounds), 0x00);
        assert_eq!(std::mem::offset_of!(PeerView, stakes), 0x18);
        assert_eq!(std::mem::offset_of!(PeerView, execution), 0x90);
        assert_eq!(std::mem::offset_of!(State, stakes), 0x00);
        assert_eq!(std::mem::offset_of!(State, rounds), 0x28);
        assert_eq!(std::mem::offset_of!(State, execution), 0x60);
    }

    #[test]
    fn async_receiver_loop_merges_evicts_and_decrements_pending() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("build current-thread runtime");
        rt.block_on(async {
            let (tx, mut rx) = unbounded::<PeerView>("nv_stream_apply_execution_state");
            let state = Arc::new(Mutex::new(State::empty()));
            let pending = Arc::clone(&rx.pending);

            // Send 35 updates (rounds 1..=35), plus an older execution round at the end.
            for r in 1..=35u64 {
                pending.fetch_add(1, Relaxed);
                tx.send(make_update(r, r as u8, if r == 35 { 10 } else { r * 2 }))
                    .expect("send update");
            }
            // Also send duplicate round 35 with different payload — occupied slot must stay unchanged.
            pending.fetch_add(1, Relaxed);
            tx.send(make_update(35, 0xFF, 5)).expect("send dup");
            drop(tx);

            while let Some(update) = rx.recv().await {
                let mut guard = state.lock();
                apply_update(&mut guard, &update);
                drop(guard);
            }

            assert_eq!(pending.load(Relaxed), 0);
            let guard = state.lock();
            assert_eq!(guard.rounds.len(), 30);
            assert_eq!(guard.stakes.len(), 30);
            // Rounds 1..=5 evicted; 6..=35 retained.
            assert!(guard.rounds.get(&5).is_none());
            assert!(guard.rounds.get(&6).is_some());
            // Round 35 kept first insertion ([35; 20]), not duplicate ([0xFF; 20]).
            assert!(guard.rounds.get(&35).unwrap().contains(&[35u8; 20]));
            assert!(!guard.rounds.get(&35).unwrap().contains(&[0xFFu8; 20]));
            // Monotonic max execution round: max over 2..=68 is 68.
            assert_eq!(guard.execution, 68);
        });
    }
}
