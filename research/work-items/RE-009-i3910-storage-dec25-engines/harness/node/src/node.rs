//! Construction of the fast and the slow engine of a node. MIT.
use base::{engine::*, lock::*, state::*};
use std::sync::Arc;

pub type FastLock = Lock<Engine<Box<Fast>>>;

/// The fast engine works on a copy of the state with its own stores; the slow engine owns the given state.
#[inline(never)]
pub fn engines(state: Box<State>, setup: Setup, recording: bool) -> (Arc<FastLock>, Arc<Shared>) {
    let copy = Box::new(state.with_dbs(open(fast_dir())));
    // The engine is made inside the call: in a `let` of its own its stack slot would live for the whole function.
    let fast = Arc::new(
        Lock::new(
            Engine::fast(base::state::fast(copy, setup)),
            "fast_abci_engine",
            Sampling::Never,
            WriteSampling::Never,
        )
        .with_tracking()
        .without_write_sampling(),
    );
    let height = fast.height("fast_height");
    let mut slow = Slow::new(state).tracked(height);
    if recording {
        slow.recording = true;
    }
    let slow = Arc::new(Shared::new(slow.build(), "node_slow_abci_engine"));
    (fast, slow)
}
