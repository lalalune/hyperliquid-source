//! Clean-room model of the #115 worker that delivers queued messages to one peer
//! (node/src/consensus/network.rs). MIT. Only the poll of `deliver` is matched; names are inferred.
use node115_base::build_mode::cached_arguments;
use std::{future::Future, hint::black_box, net::SocketAddr, sync::Arc, time::Instant};
use tokio::sync::mpsc::Receiver;
use wire::Client;

/// A payload and the time it was queued.
pub type Queued = (Arc<Vec<u8>>, Instant);
pub type Address = [u8; 20];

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

pub async fn deliver(from: Address, to: Address, description: String, address: SocketAddr, mut queue: Receiver<Queued>, flag: bool) {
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

// Scaffolding from here on. It decides which functions share a codegen unit, and is not evidence about #115.
type Roots = (*const (), *const ());
fn roots<F: Future>(_: &F) -> Roots { (F::poll as *const (), std::ptr::drop_in_place::<F> as *const ()) }
/// Other users of the client: with them its polls stay separate functions.
fn write(client: &mut Client, bytes: &[u8]) -> Roots { roots(&client.write(bytes, 5.0)) }
fn connect(client: &mut Client, seconds: f64) -> Roots { roots(&client.connect(seconds)) }

pub mod start {
    use super::*;
    #[inline(never)]
    pub fn worker(from: Address, to: Address, description: String, address: SocketAddr, queue: Receiver<Queued>, flag: bool) -> Roots {
        roots(&deliver(from, to, description, address, queue, flag))
    }
}
/// A unit of its own that also drops a queue. The queue's drain is then a call, as in #115.
pub mod owner {
    use super::*;
    pub struct Pair(pub Receiver<Queued>, pub u64);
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
    pub fn pair(pair: Pair) {
        black_box(pair.1);
        pads!(0 10 20 30 40 50 60 70 80 90 100 110 120 130 140 150 160 170 180 190 200 210 220 230 240 250 260 270 280 290
              300 310 320 330 340 350 360 370 380 390 400 410 420 430 440 450 460 470 480 490);
    }
}
#[inline(never)]
pub fn keep() {
    black_box([start::worker as *const (), owner::pair as *const (), write as *const (), connect as *const ()]);
}
