//! Keep concrete read futures for object inspection. Never poll them.
use net_utils::tcp::{asynchronous::Stream, client::Client};
use std::{future::Future, hint::black_box};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Roots = (*const (), *const ());

fn roots<F: Future>(_: &F) -> Roots {
    (
        F::poll as *const (),
        std::ptr::drop_in_place::<F> as *const (),
    )
}

use net_utils::gossip::TcpGreeting;

fn frame(stream: &mut Stream, desc: &str) -> Roots {
    roots(&async { stream.read_greeting(desc).await.map(|g| g.send_abci) })
}

fn read(stream: &mut Stream, desc: &str, flag: bool, limit: u64, blocking: bool) -> Roots {
    roots(&async {
        stream
            .read_bincode::<TcpGreeting>(flag, desc, limit, blocking)
            .await
            .map(|g| g.broadcast_group)
    })
}

fn rpc(client: &mut Client, limit: u64, seconds: f64) -> Roots {
    roots(&client.read_bincode_response::<TcpGreeting>(limit, seconds))
}

fn raw(stream: &mut Stream) -> Roots {
    roots(&stream.read_frame(11_000_000, true))
}
fn main() {
    black_box([
        frame as *const (),
        read as *const (),
        rpc as *const (),
        raw as *const (),
    ]);
}
