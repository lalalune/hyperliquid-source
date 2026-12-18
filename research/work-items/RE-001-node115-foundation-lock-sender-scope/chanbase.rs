//! Upstream crate of the channel item stand-in. Dropping a bounded sender here
//! instantiates the channel Arc::drop_slow in this crate, so after ThinLTO the
//! scope reaches it through the GOT, as node #115 does.
pub struct Item(pub [u64; 3]);

pub fn release(tx: tokio::sync::mpsc::Sender<Item>) {
    drop(std::hint::black_box(tx));
}
