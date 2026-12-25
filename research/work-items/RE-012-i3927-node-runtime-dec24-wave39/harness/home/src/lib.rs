//! node/src/nv_stream.rs: a task that follows the peer views sent by consensus.
//! Names and unused fields are stand-ins; sizes, offsets and drop order are those of node #115.
use net_utils::channel::{channel, Receiver, Sender};
use parking_lot::Mutex;
use std::{collections::BTreeMap, future::Future, pin::Pin, sync::Arc};

pub struct Row {
    key: u64,
    values: BTreeMap<u64, u64>,
}

pub struct Stakes {
    key: u64,
    first: BTreeMap<u64, u64>,
    second: BTreeMap<u32, u64>,
    rest: u64,
}

pub enum Kind {
    Map(BTreeMap<u64, u64>),
    None,
    List(Vec<[u64; 4]>, u64),
}

/// 176 bytes. The offsets of `rows`, `stakes` and `height` are used by the matched code.
#[repr(C)]
pub struct PeerView {
    rows: Vec<Row>,
    stakes: Vec<Stakes>,
    kind: Kind,
    first: BTreeMap<u64, u64>,
    second: BTreeMap<u64, u64>,
    rest: [u64; 2],
    height: u64,
    third: BTreeMap<u64, u64>,
}

/// Stand-in for the map at +0x28 of the state. The body of 0x5acfd40 is not claimed.
#[derive(Default)]
struct Rows {
    map: BTreeMap<u64, u64>,
    rest: [u64; 4],
}

/// Stand-in for the map at +0 of the state. The body of 0x5ad0110 is not claimed.
#[derive(Default)]
struct Totals {
    map: BTreeMap<u32, u64>,
    rest: [u64; 2],
}

impl Rows {
    #[inline(never)]
    fn extend(&mut self, rows: &[Row]) {
        for row in rows {
            self.rest[0] ^= row.key;
            self.map.append(&mut row.values.clone());
        }
        assert!(self.rest[1] != 3);
    }
}

impl Totals {
    #[inline(never)]
    fn extend(&mut self, stakes: &[Stakes]) {
        for row in stakes {
            self.rest[0] ^= row.key;
            self.map.append(&mut row.second.clone());
        }
        assert!(self.rest[1] != 3);
    }
}

#[derive(Default)]
pub struct State {
    totals: Totals,
    rows: Rows,
    height: u64,
}

impl State {
    fn update(&mut self, view: &PeerView) {
        self.rows.extend(&view.rows);
        self.totals.extend(&view.stakes);
        if view.height >= self.height {
            self.height = view.height;
        }
    }
}

pub type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The future of this task is polled by 0x5a820d0.
#[inline(never)]
pub fn follow(mut views: Receiver<PeerView>, state: Arc<Mutex<State>>) -> Task {
    Box::pin(async move {
        while let Some(view) = views.recv().await {
            state.lock().update(&view);
        }
    })
}

/// Opening the channel here keeps tokio's channel code in the codegen unit of the task.
#[inline(never)]
pub fn open() -> (Sender<PeerView>, Receiver<PeerView>) {
    channel("peer views", 5000)
}

#[inline(never)]
pub fn state() -> Arc<Mutex<State>> {
    let state = Arc::new(Mutex::new(State::default()));
    drop(state.clone());
    state
}
