//! Clean-room model of the #115 supervisor that keeps one outbound worker per peer (node/src/consensus/server.rs), with the
//! worker it starts (network.rs). MIT. Only the poll of `node_ip_updater` is matched here; names are inferred.
use node115_base::build_mode::cached_arguments;
use std::{collections::BTreeSet, future::Future, hint::black_box, net::{Ipv4Addr, SocketAddr}, sync::Arc, time::Instant};
use tokio::sync::mpsc::{Receiver, Sender, channel};
use wire::Client;

/// A payload and the time it was queued.
pub type Queued = (Arc<Vec<u8>>, Instant);
pub use bl::Address;

/// A log line. Only the check of the cached arguments is left of it in #115.
#[inline(always)]
fn log(_line: impl FnOnce() -> String) { cached_arguments(); }

/// When the peer may be dialed again, and which items a new connection still accepts.
pub struct Retry { failed_at: Option<Instant>, connected_before: bool, reject_before: Option<Instant> }
impl Retry {
    fn new() -> Self { Self { failed_at: None, connected_before: false, reject_before: None } }
    /// Two seconds have passed since the last failure.
    fn ready(&self) -> bool { self.failed_at.is_none_or(|at| lu::elapsed(at) >= 2.0) }
    /// After a reconnect, items queued before the dial began are refused.
    fn opened(&mut self, started: Instant) {
        if self.failed_at.is_some() || self.connected_before { self.reject_before = Some(started); }
        self.connected_before = true;
        self.failed_at = None;
    }
    /// Logs only the first failure of a streak.
    fn failed(&mut self, line: impl FnOnce() -> String) {
        if self.failed_at.is_none() { log(line); }
        self.failed_at = Some(Instant::now());
    }
}

pub async fn deliver(from: Address, to: Address, address: SocketAddr, description: String, mut queue: Receiver<Queued>, flag: bool) {
    let mut client = Client::new(address, description);
    let mut retry = Retry::new();
    let mut dropped = 0u64;
    while let Some(item) = queue.recv().await {
        if lu::elapsed(item.1) > 5.0 {
            dropped = dropped.saturating_add(1);
            continue;
        }
        let ready = retry.ready();
        let open = client.is_connected();
        if ready && !open {
            let started = Instant::now();
            match client.connect(2.0).await {
                Ok(()) => {
                    log(|| format!("connected {address} {from:?} {to:?} {flag}"));
                    retry.opened(started);
                    dropped = 0;
                }
                Err(_error) => retry.failed(|| format!("not connected {address} {from:?} {to:?} {flag}")),
            }
        }
        let age = lu::elapsed(item.1);
        let sent = if client.is_connected() && age <= 5.0 && !retry.reject_before.is_some_and(|at| item.1 < at) {
            match client.write(&item.0, 20.0).await {
                Ok(()) => true,
                Err(_error) => {
                    retry.failed(|| format!("not sent {address} {from:?} {to:?} {flag} {age}"));
                    false
                }
            }
        } else {
            false
        };
        if !sent { dropped = dropped.saturating_add(1); }
    }
}

/// Starts the worker of one peer.
fn forward(from: Address, ip: Ipv4Addr, to: Address, queue: Receiver<Queued>, flag: bool) {
    let name = format!("forward msgs from src={from:?} to dest={to:?}");
    let address = SocketAddr::from((ip, 4003));
    let description = format!("{name} {address}");
    tokio::spawn(deliver(from, to, address, description, queue, flag));
}

pub mod server {
    use super::*;
    use bl::{Tracked, check, fill, l1_map::{L1Map, prune}};
    use chrono::NaiveDateTime;
    pub struct Peers { pub queues: L1Map<Address, (Ipv4Addr, Sender<Queued>)> }
    pub struct Nodes { pub ips: L1Map<Address, Ipv4Addr> }

    #[inline(always)]
    fn expiry(now: &NaiveDateTime) -> NaiveDateTime {
        now.checked_add_signed(chrono::Duration::from_std(std::time::Duration::from_secs_f64(black_box(30.0))).unwrap()).unwrap_or(NaiveDateTime::MAX)
    }
    #[inline(always)]
    pub fn addresses(peers: &Tracked<Peers>) -> L1Map<Address, Ipv4Addr> {
        peers.write("unprocessed_validator_to_ip", |p| {
            fill!(check(&p.queues.len()));
            p.queues.iter().map(|(k, v)| (*k, v.0)).fold(L1Map::default(), |mut m, (k, v)| { m.insert(k, v); m })
        })
    }
    #[inline(always)]
    pub fn copy(nodes: &Tracked<Nodes>) -> Vec<(Address, Ipv4Addr)> {
        nodes.write("connecting_new_ip_copy_node_ips", |n| { fill!(check(&n.ips.len())); n.ips.iter().map(|(k, v)| (*k, *v)).collect() })
    }
    #[inline(always)]
    pub fn insert(peers: &Tracked<Peers>, validator: &Address, ip: &Ipv4Addr, sender: Sender<Queued>) {
        peers.write("insert", move |p| { fill!(check(&p.queues.len())); p.queues.insert(*validator, (*ip, sender)); })
    }
    #[inline(always)]
    pub fn remove(peers: &Tracked<Peers>, inactive: &BTreeSet<Address>) {
        peers.write("remove_inactive_validators", |p| { fill!(check(&p.queues.len())); for validator in inactive.iter() { p.queues.remove(validator); } })
    }
    /// Notes when each unprocessed validator is to be removed.
    #[inline(always)]
    pub fn expire_all(until: &mut L1Map<Address, NaiveDateTime>, unprocessed: L1Map<Address, Ipv4Addr>, now: &NaiveDateTime) {
        for (validator, ip) in unprocessed {
            until.entry(validator).or_insert_with(|| { log(|| format!("inactive {validator:?} {ip}")); expiry(now) });
        }
    }
    /// Follows the validators' addresses and keeps one worker per peer.
    pub fn node_ip_updater(peers: Arc<Tracked<Peers>>, nodes: Arc<Tracked<Nodes>>, sentries: BTreeSet<Address>, home: Address) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            let mut until: L1Map<Address, NaiveDateTime> = L1Map::default();
            loop {
                let mut unprocessed = addresses(&peers);
                let mut active = false;
                let node_ips = copy(&nodes);
                for (validator, ip) in node_ips {
                    if validator == home { active = true; continue; }
                    if unprocessed.remove(&validator) == Some(ip) { continue; }
                    log(|| format!("connecting {validator:?} {ip}"));
                    let (sender, queue) = channel(10_000);
                    insert(&peers, &validator, &ip, sender);
                    forward(home, ip, validator, queue, sentries.contains(&validator));
                }
                let now = bl::now();
                if !unprocessed.is_empty() { for (validator, ip) in unprocessed { until.entry(validator).or_insert_with(|| { log(|| format!("inactive {validator:?} {ip}")); expiry(&now) }); } }
                let mut inactive = BTreeSet::new();
                prune(&mut until, &now, &mut inactive);
                if !inactive.is_empty() {
                    remove(&peers, &inactive);
                }
                if !active { panic!("Home validator has left the active set. May not have enough stake to be in active set."); }
                lu::sleep(5.0).await;
            }
        })
    }
    /// Filler that keeps this unit the largest.
    #[inline(never)]
    pub fn pad<const N: usize>(x: &mut [u64; 64]) {
        let mut i = 0;
        while i < 64 { x[i] = black_box(x[i].wrapping_mul(N as u64) ^ i as u64); i += 1; }
        black_box(x);
    }
    macro_rules! pads { ($($a:literal)*) => { $( ten!($a); )* }; }
    macro_rules! ten { ($a:literal) => { black_box([one!($a, 0), one!($a, 1), one!($a, 2), one!($a, 3), one!($a, 4), one!($a, 5), one!($a, 6), one!($a, 7), one!($a, 8), one!($a, 9)]) }; }
    macro_rules! one { ($a:literal, $b:literal) => { pad::<{ $a + $b }> as *const () }; }
    #[inline(never)]
    pub fn filler() {
        pads!(0 10 20 30 40 50 60 70 80 90 100 110 120 130 140 150 160 170 180 190 200 210 220 230 240 250 260 270 280 290 300 310 320 330 340 350 360 370 380 390 400 410 420 430 440 450 460 470 480 490 500 510 520 530 540 550 560 570 580 590);
    }
    #[inline(never)]
    pub fn keep() -> [*const (); 4] {
        filler();
        fn nap(x: f64) -> Roots { roots(&lu::sleep(x)) }
        fn root(p: Arc<Tracked<Peers>>, n: Arc<Tracked<Nodes>>, s: BTreeSet<Address>, h: Address) { black_box(node_ip_updater(p, n, s, h)); }
        [super::second::others as *const (), root as *const (), nap as *const (), bl::now as *const ()]
    }
}

// Scaffolding from here on. It decides which functions share a codegen unit, and is not evidence about #115.
type Roots = (*const (), *const ());
fn roots<F: Future>(_: &F) -> Roots { (F::poll as *const (), std::ptr::drop_in_place::<F> as *const ()) }
/// Other users of the client: with them its polls stay separate functions.
fn write(client: &mut Client, bytes: &[u8]) -> Roots { roots(&client.write(bytes, 5.0)) }
fn connect(client: &mut Client, seconds: f64) -> Roots { roots(&client.connect(seconds)) }

/// Filler for the unit of the bounded channel.
pub mod wide {
    use super::*;
    fn send<const N: usize>(s: &Sender<[u8; N]>) -> Roots { roots(&s.send([0; N])) }
    #[inline(never)]
    pub fn all() { black_box([send::<1> as *const (), send::<2> as *const (), send::<3> as *const (), send::<4> as *const (), send::<5> as *const ()]); }
}
pub mod start {
    use super::*;
    #[inline(never)]
    pub fn worker(from: Address, to: Address, description: String, address: SocketAddr, queue: Receiver<Queued>, flag: bool) -> Roots {
        roots(&deliver(from, to, address, description, queue, flag))
    }
}
/// Second users of what #115 calls.
pub mod second {
    use super::{*, server::*};
    use bl::{Tracked, check, fill, l1_map::{L1Map, prune}};
    use chrono::NaiveDateTime;
    pub fn others(nodes: &Tracked<Nodes>, sender: Sender<Queued>, other: Receiver<Queued>, peers: &Tracked<Peers>, mut a: L1Map<Address, Ipv4Addr>, mut b: L1Map<Address, NaiveDateTime>, k: Address, now: &NaiveDateTime, set: &mut BTreeSet<Address>) {
        let (tx, rx) = channel::<Queued>(7);
        check(&tx); drop(tx); drop(rx);
        check(&(addresses(peers), copy(nodes)));
        insert(peers, &k, &Ipv4Addr::LOCALHOST, sender);
        remove(peers, set);
        check(&a.remove(&k));
        prune(&mut b, now, set);
        let ip = Ipv4Addr::LOCALHOST;
        forward(k, Ipv4Addr::LOCALHOST, k, other, true);
        expire_all(&mut b, a, now);
        for x in std::mem::take(set) { check(&x); }
        peers.write("other", |p| check(&p.queues.len()));
    }
}
#[inline(never)]
pub fn keep() {
    black_box([start::worker as *const (), write as *const (), connect as *const ()]); wide::all();
    black_box(server::keep());
}
