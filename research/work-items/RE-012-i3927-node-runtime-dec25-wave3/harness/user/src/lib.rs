#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use up::gossip::TcpGreeting;
use std::{future::{Future, Ready}, hint::black_box, net::{Ipv4Addr, SocketAddr}};
use tokio::time::Timeout;
#[path = "../../../../RE-012-i3911-gossip-exchange-poll/user/src/expired.rs"]
pub mod expired;
#[path = "../../../../RE-012-i3911-gossip-request-polls/user/src/gossip_rpc_client.rs"]
pub mod gossip_rpc_client;
pub mod peers;
pub mod node;
type Roots = (*const (), *const ());
fn roots<F: Future>(_: &F) -> Roots { (F::poll as *const (), std::ptr::drop_in_place::<F> as *const ()) }
/// Only the poll of the timed future, so its drop stays out of this unit.
fn timed<F: Future>(_: F) -> *const () { <Timeout<F> as Future>::poll as *const () }
/// Only the drop of the future, so its poll stays out of this unit.
fn released<F: Future>(_: &F) -> *const () { std::ptr::drop_in_place::<F> as *const () }
fn survey(ip: Ipv4Addr) -> Roots { roots(&peers::survey(ip)) }
fn timed_survey(ip: Ipv4Addr) -> *const () { timed(peers::survey(ip)) }
fn greet(address: SocketAddr, greeting: &TcpGreeting) -> *const () { timed(peers::greet(address, greeting)) }
fn serve(stream: &mut up::tcp::Stream, greeting: &TcpGreeting) -> *const () { timed(peers::serve(stream, greeting)) }
fn relay(addresses: [SocketAddr; 2]) -> *const () { timed(peers::relay(addresses)) }
fn pause(times: u32, seconds: f64) -> *const () { timed(peers::pause(times, seconds)) }
fn probe(address: SocketAddr, note: Option<String>) -> *const () { released(&peers::probe(address, note)) }
fn late(timer: &Timeout<Ready<()>>, address: &SocketAddr, failure: Option<String>) -> usize { expired::Expired::expired(timer, address, failure) }
/// The error for a port nobody listens on.
fn refused(port: u16) -> anyhow::Error { anyhow::anyhow!("no gossip peer on port {port}") }
#[inline(never)]
pub fn keep() {
    black_box([
        survey as *const (), timed_survey as *const (), greet as *const (), serve as *const (), relay as *const (), pause as *const (),
        verify as *const (), probe as *const (), late as *const (), refused as *const (), peers::request_bytes as *const (), peers::stored_response as *const (),
    ]);
}
fn verify(ip: Ipv4Addr) -> *const () { timed(node::verified(ip)) }
