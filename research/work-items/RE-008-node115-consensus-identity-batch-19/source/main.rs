//! Calls the model twice so that nothing is removed or specialised.
use server::{serve::serve, types::*};
use std::sync::Arc;

fn main() {
    let runtime = tokio::runtime::Builder::new_multi_thread().build().unwrap();
    let _guard = runtime.enter();
    let shared = Arc::new(Shared { state: Default::default() });
    for i in std::hint::black_box(0..2u64) {
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], i as u16));
        let stream = Stream { buffer: vec![i as u8], words: [i; 16] };
        serve(stream, peer, i, i, Name { words: [i; 4] }, i, shared.clone());
    }
}
