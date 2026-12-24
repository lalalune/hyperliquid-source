#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use up::gossip::GossipRpcRequest;
use std::{future::Future, hint::black_box, net::Ipv4Addr};
pub mod expired;
#[path = "../../../RE-012-i3911-exchange-future-drops/user/src/gossip_rpc_client.rs"]
pub mod gossip_rpc_client;
#[path = "../../../RE-012-i3911-exchange-future-drops/user/src/peers.rs"]
pub mod peers;
type Roots = (*const (), *const ());
fn roots<F: Future>(_: &F) -> Roots { (F::poll as *const (), std::ptr::drop_in_place::<F> as *const ()) }
fn timed<F: Future>(f: F) -> Roots { roots(&tokio::time::timeout(std::time::Duration::from_secs(9), f)) }
fn a(ip: &Ipv4Addr, r: &GossipRpcRequest) -> Roots { roots(&gossip_rpc_client::gossip_rpc_request(ip, r)) }
async fn second(ip: Ipv4Addr) -> bool { matches!(tokio::time::timeout(std::time::Duration::from_secs(9), gossip_rpc_client::exchange(&ip, &GossipRpcRequest::Status)).await, Ok(Ok(_))) }
fn b(ip: Ipv4Addr) -> Roots { roots(&second(ip)) }
fn c(a: std::net::SocketAddr, g: &up::gossip::TcpGreeting) -> Roots { timed(peers::greet(a, g)) }
fn d(a: &mut up::tcp::Stream, g: &up::gossip::TcpGreeting) -> Roots { timed(peers::serve(a, g)) }
fn e(a: [std::net::SocketAddr; 2]) -> Roots { timed(peers::relay(a)) }
fn f(n: u32, s: f64) -> Roots { timed(peers::pause(n, s)) }
fn g(t: &tokio::time::Timeout<std::future::Ready<()>>, a: &std::net::SocketAddr, n: Option<String>) -> usize { expired::Expired::expired(t, a, n) }
#[inline(never)] pub fn keep() { black_box([g as *const (), f as *const (), a as *const (), b as *const (), c as *const (), d as *const (), e as *const ()]); }
