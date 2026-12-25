//! The state of the node for its supervisor: `node save visor_abci_state`
//! (`0x5a39630`), a thread of both run modes (`0x2aed348`, `0x2cb8968`).
//!
//! At once and then every five seconds it replaces
//! `hyperliquid_data/visor_abci_state.json` and adds a line to the hourly file
//! below `data/visor_abci_states`. It is a `thread_spawn_forever` thread of
//! #115, so a snapshot that cannot be written ends the node: the error is an
//! `unwrap` (`node/src/node.rs:914:42`), and then come the warning, 20 s and
//! status 1. As for the freeze height file, the data directory stands for the
//! `hl` directory of #115.
//!
//! The thread that applies blocks also writes the snapshot, when it stores a
//! checkpoint (`0x5a08250`) and when the freeze height changes (`0x59ec380`).

use std::process;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, NaiveDateTime};
use node_runtime::stream_msg::{VisorAbciState, VisorStatePublisher, write_visor_snapshot};
use node115_base::supervision;
use node115_base::time::utc_now;

use crate::engine::{BINARY_HARDFORK_VERSION, NodeEngine};
use crate::live_stream::random_word;

const SAVE_THREAD: &str = "node save visor_abci_state";

fn state(engine: &NodeEngine) -> VisorAbciState {
    let millis = engine.exchange_time_ms();
    let consensus_time = i64::try_from(millis).ok().and_then(DateTime::from_timestamp_millis);
    VisorAbciState {
        hardfork_version: BINARY_HARDFORK_VERSION,
        // Where the current hardfork began (context `+0x10`). #115 moves it when
        // it starts on a frozen state. No such step here: all chains start at 0.
        initial_height: 0,
        height: engine.latest_height(),
        scheduled_freeze_height: engine.freeze_height(),
        consensus_time: consensus_time.map_or(NaiveDateTime::MAX, |time| time.naive_utc()),
        // Read after the engine (0x4fc48ed).
        wall_clock_time: utc_now(),
    }
}

fn draw() -> u32 {
    random_word() as u32
}

/// The snapshot alone.
pub(crate) fn write(engine: &NodeEngine) -> Result<(), String> {
    let home = engine.data_dir().to_string_lossy();
    write_visor_snapshot(&home, &state(engine), utc_now, draw)
        .map_err(|e| format!("cannot write visor_abci_state: {e}"))
}

/// Start the thread. Requires a Tokio runtime with timers.
pub(crate) fn spawn_save_thread(engine: &Arc<RwLock<NodeEngine>>) {
    let engine = Arc::clone(engine);
    let save = move || {
        let read = || engine.read().expect("the engine lock is not poisoned");
        let home = read().data_dir().to_string_lossy().into_owned();
        VisorStatePublisher::open(&home, utc_now, draw).run(|_| state(&read()))
    };
    supervision::spawn_thread(
        SAVE_THREAD,
        Box::new(save),
        |message| eprintln!("WARN {message}"),
        |code| process::exit(code),
    );
}
