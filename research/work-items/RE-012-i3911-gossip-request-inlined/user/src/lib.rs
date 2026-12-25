#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use up::gossip::TcpGreeting;
use std::{future::Future, hint::black_box, net::{Ipv4Addr, SocketAddr}};
use tokio::time::Timeout;
#[path = "../../../RE-012-i3911-gossip-request-polls/user/src/gossip_rpc_client.rs"]
pub mod gossip_rpc_client;
#[path = "../../../RE-012-i3911-gossip-request-polls/user/src/peers.rs"]
pub mod peers;
type Roots = (*const (), *const ());
/// Poll and drop of a future with a time limit. The poll goes to the unit of tokio's `Timeout`.
fn timed<F: Future>(_: F) -> Roots { (<Timeout<F> as Future>::poll as *const (), std::ptr::drop_in_place::<Timeout<F>> as *const ()) }
fn survey(ip: Ipv4Addr) -> Roots { timed(peers::survey(ip)) }
fn greet(address: SocketAddr, greeting: &TcpGreeting) -> Roots { timed(peers::greet(address, greeting)) }
fn serve(stream: &mut up::tcp::Stream, greeting: &TcpGreeting) -> Roots { timed(peers::serve(stream, greeting)) }
fn relay(addresses: [SocketAddr; 2]) -> Roots { timed(peers::relay(addresses)) }
fn pause(times: u32, seconds: f64) -> Roots { timed(peers::pause(times, seconds)) }
#[inline(never)]
pub fn keep() {
    black_box([
        survey as *const (), greet as *const (), serve as *const (), relay as *const (), pause as *const (),
        peers::request_bytes as *const (), peers::stored_response as *const (),
    ]);
}
