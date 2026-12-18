//! node/src/consensus/validator_set.rs: the proposer observer cell (node #115 0x5945030).
use hl_i3908_p02f_base::Observer;
use parking_lot::Mutex;
use std::sync::LazyLock;

pub static PROPOSER: LazyLock<Mutex<Observer>> = LazyLock::new(|| {
    let mut observer = Observer::new(false, "proposer", 0.005);
    observer.sample = Some(0.25);
    Mutex::new(observer)
});

#[inline(never)]
pub fn record_proposer() -> u64 {
    PROPOSER.lock().rest()
}
