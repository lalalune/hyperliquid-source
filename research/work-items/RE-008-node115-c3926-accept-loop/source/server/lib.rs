//! node/src/consensus/server.rs: the loop that accepts connections. MIT.
#![allow(dead_code)] // Stand-in fields only give the types their size and drop code.
use base::*;
use net::*;
use parking_lot::Mutex;
use std::future::Future;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

#[derive(Clone)]
pub struct Core { pub a: Arc<u64>, pub b: Arc<u32> }
pub struct Peer { pub name: String, pub x: [u64; 2] }
pub struct Plain { pub net: Handles, pub from: Address }
pub type Counts = Mutex<L1Map<(IpAddr, u16), u64>>;

/// One accepted stream with everything its task needs.
pub struct Accepted<C, T> {
    pub conn: Conn,
    pub sender: Counted<T>,
    pub ctx: C,
    pub peer: Arc<Peer>,
    pub counts: Arc<Counts>,
    pub name: &'static str,
    pub addr: SocketAddr,
    pub known: bool,
}
impl<C, T> Accepted<C, T> {
    pub fn admit(self) { fill!(check(&(&self.conn, &self.addr, &self.sender, &self.ctx, &self.peer, &self.counts, self.name, self.known))); }
}

/// Stands for one await of the real accept.
struct Step<'a, T>(&'a T);
impl<T> Future for Step<'_, T> {
    type Output = ();
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<()> { check(&(self.0, &cx)); if black_box(true) { Poll::Pending } else { Poll::Ready(()) } }
}
struct Kept<const N: usize>([u64; N]);
impl<const N: usize> Drop for Kept<N> { #[inline(always)] fn drop(&mut self) { fill!(check(&self.0)) } }
/// Stand-in for the accept of one listener: only its size, its captures and its result are used.
async fn accept(listener: &Listener, label: &'static str) -> (Conn, SocketAddr) {
    let kept = Kept(black_box([0; 23]));
    Step(&kept).await;
    {
        let more = Kept(black_box([0; 25]));
        Step(&more).await;
    }
    Step(&(&kept, listener, label)).await;
    black_box(None).unwrap()
}
#[inline(never)]
fn limit_hit(writer: &mut Writer, refusal: Refusal) -> [u64; 3] { check(&(&writer.words, &refusal)); black_box([0; 3]) }

/// Starts the task of one RPC connection.
#[inline(never)]
pub fn serve(conn: Conn, addr: SocketAddr, core: Core, permit: Permit, peer: Arc<Peer>, refusals: Arc<Rejections>) {
    let task = Box::new((conn, addr, core, permit, peer, refusals));
    fill!(check(&task));
}
/// Scaffolding: second callers, so that the stand-ins stay separate functions, as in #115.
#[inline(never)]
pub fn others(x: Accepted<Plain, String>, y: Accepted<Named, [u64; 6]>, f: &Timed<Firewall>, ip: &Ipv4Addr) { x.admit(); y.admit(); check(&allowed(f, *ip)); }

/// True for this machine and for the addresses of known nodes.
#[inline(always)]
fn allowed(stats: &Timed<Firewall>, ip: Ipv4Addr) -> bool {
    if ip == Ipv4Addr::LOCALHOST { return true; }
    let label = Label::Fixed("server_is_node_ip");
    scope(&stats.stats, || { fill!(check(&(&raw const stats.data, &ip, &label))); black_box(true) }, None)
}
type Loop = Pin<Box<dyn Future<Output = ()>>>;
/// Boxes the loop, as the spawn in #115 does.
#[inline(never)]
pub fn accept_loop(
    external: Listener,
    network: Listener,
    rpc: Listener,
    peer: Arc<Peer>,
    net: Handles,
    texts: Counted<String>,
    stats: Arc<Timed<Firewall>>,
    messages: Counted<[u64; 6]>,
    core: Core,
    refusals: Arc<Rejections>,
    from: Address,
    unused: u32,
) -> Loop {
    Box::pin(async move {
        // Gives the captures the order they have in #115.
        let _ = (&external, &network, &rpc, &peer, &net, &texts, &stats, &messages, &core, &refusals, &from, &unused);
        let counts: Arc<Counts> = Arc::new(Mutex::new(L1Map::default()));
        let pool = Pool::new(32, 4, "consensus_rpc");
        loop {
            tokio::select! {
                (conn, addr) = accept(&external, "consensus external tx") => {
                    build_mode();
                    let (net, sender) = (net.clone(), texts.clone());
                    Accepted { conn, sender, ctx: Plain { net, from }, peer: peer.clone(), counts: counts.clone(), name: "external_tx", addr, known: false }.admit();
                }
                (conn, addr) = accept(&network, "consensus network") => {
                    let ip = match &addr { SocketAddr::V4(v4) => *v4.ip(), SocketAddr::V6(_) => continue };
                    if !allowed(&stats, ip) { continue; }
                    build_mode();
                    // The block keeps one more copy of the value, as in #115.
                    {
                        let accepted = Accepted {
                            conn,
                            sender: messages.clone(),
                            ctx: Named::new(ip, stats.clone(), net.clone()),
                            peer: peer.clone(),
                            counts: counts.clone(),
                            name: "consensus",
                            addr,
                            known: true,
                        };
                        std::convert::identity(accepted)
                    }
                    .admit();
                }
                (conn, addr) = accept(&rpc, "consensus rpc") => {
                    build_mode();
                    let permit = pool.try_acquire_owned(&addr.ip());
                    match permit {
                        Some(permit) => serve(conn, addr, core.clone(), permit, peer.clone(), refusals.clone()),
                        None => {
                            let held = &mut *refusals.lock();
                            limit_hit(held, Refusal { reason: "Dropping tcp stream over concurrency limit", from: addr });
                        }
                    }
                }
            }
        }
    })
}
