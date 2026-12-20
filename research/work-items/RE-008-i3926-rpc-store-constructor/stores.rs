// New fields for the profiled stores. The counter, observer and queue
// are layout witnesses. See the lock-observers and batch-17 packets.
use node115_base::daily_liner::DailyLiner;
use rustc_hash::FxHashMap;
use std::sync::Mutex;

pub struct Tail {
    pub local: Mutex<Observer>,
    pub table: Mutex<FxHashMap<[u8; 20], Observer>>,
    pub other: u64,
    pub callback: Box<dyn Send + Sync>,
}

#[repr(C)]
#[derive(Default)]
pub struct Data {
    secondary: Option<f64>,
    state: [u64; 3],
    name: String,
    queue: VecDeque<f64>,
    readings: Vec<f64>,
    counts: [u64; 2],
    sum: f64,
    maximum: f64,
    first: Option<DailyLiner>,
    second: Option<DailyLiner>,
    other: [u64; 8],
}

#[repr(C)]
#[derive(Default)]
pub struct Observer {
    pub data: Data,
    pub limit: u64,
    pub tail: [u64; 4],
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Tail>() == 680 && size_of::<Observer>() == 608);
    assert!(offset_of!(Tail, callback) == 0);
    assert!(offset_of!(Tail, local) == 16);
    assert!(offset_of!(Tail, table) == 632);
    assert!(offset_of!(Data, first) == 0x98 && offset_of!(Data, second) == 0x148);
    assert!(offset_of!(Tx, tail) == 128 && offset_of!(Block, tail) == 128);
};

pub enum Update {
    Block([u8; 39], Box<Header>),
    Tx([u8; 39], Arc<Vec<u8>>),
}

// A second owner in the upstream crate keeps channel Arc cleanup there.
pub fn release_queue(
    rx: tokio::sync::mpsc::UnboundedReceiver<Update>,
    tx: tokio::sync::mpsc::UnboundedSender<Update>,
) {
    drop((rx, tx))
}

#[cfg(test_values)]
impl<V> Shared<V> {
    pub fn empty(mode: bool, limit: usize) -> Self {
        Self {
            lock: 0,
            index: Index {
                keys: VecDeque::new(),
                map: L1Map::Small(VecDeque::new()),
                extra: [limit as u64, u64::from(mode)],
            },
            token: Token([u64::from(mode); 5]),
            tail: Tail {
                local: Mutex::default(),
                table: Mutex::default(),
                other: 0,
                callback: Box::new(()),
            },
        }
    }
}

#[cfg(test_values)]
impl Token {
    pub fn is_tx(&self) -> bool {
        self.0[0] == 1
    }
}
