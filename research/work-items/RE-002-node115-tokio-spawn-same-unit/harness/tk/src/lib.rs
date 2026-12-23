//! RE-002 #11389: tokio 1.53.1 `task::spawn` instances of node #115 for three future sizes.
//! The spawned `async` blocks are layout stand-ins for first-party futures: only their size and their out-of-line
//! drop glue matter. All names are ours. MIT.
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
pub struct Data<const N: usize> {
    a: Vec<String>,
    b: BTreeMap<u64, String>,
    c: Option<Arc<Vec<u64>>>,
    d: Option<Box<dyn std::any::Any + Send>>,
    e: Vec<Arc<String>>,
    rest: [u64; N],
}
struct Yield(bool);
impl Future for Yield {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 { return Poll::Ready(()); }
        self.0 = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
/// The body of the spawned block: several suspension points with different live locals keep its drop glue large.
macro_rules! work {
    ($d:ident) => {
        async move {
            let d = &mut $d;
            d.rest[0] += 1;
            Yield(false).await;
            let s = d.a.clone();
            Yield(false).await;
            let t = d.b.clone();
            Yield(false).await;
            d.rest[1] += (s.len() + t.len()) as u64;
            drop(s);
            let u = d.e.clone();
            Yield(false).await;
            d.rest[2] += (u.len() + t.len()) as u64;
        }
    };
}
#[inline(never)]
pub fn sa(mut d: Data<93>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(work!(d))
}
#[inline(never)]
pub fn sb(mut d: Data<91>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(work!(d))
}
#[inline(never)]
pub fn sc(mut d: Data<392>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(work!(d))
}
#[inline(never)]
pub fn sd(mut d: Data<30>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(work!(d))
}
#[inline(never)]
pub fn se(mut d: Data<37>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(work!(d))
}
#[inline(never)]
pub fn sf(mut d: Data<44>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(work!(d))
}
/// Filler that only moves the borders between codegen units.
pub mod pad {
    #[inline(never)]
    pub fn p0(v: &mut Vec<u64>, x: u64) {
        if x > 3 { v.push(x + 0); }
        if x > 4 { v.push(x + 1); }
        if x > 5 { v.push(x + 2); }
        if x > 6 { v.push(x + 3); }
        if x > 7 { v.push(x + 4); }
        if x > 8 { v.push(x + 5); }
        if x > 9 { v.push(x + 6); }
        if x > 10 { v.push(x + 7); }
        if x > 11 { v.push(x + 8); }
        if x > 12 { v.push(x + 9); }
        if x > 13 { v.push(x + 10); }
        if x > 14 { v.push(x + 11); }
        if x > 15 { v.push(x + 12); }
        if x > 16 { v.push(x + 13); }
        if x > 17 { v.push(x + 14); }
        if x > 18 { v.push(x + 15); }
        if x > 19 { v.push(x + 16); }
        if x > 20 { v.push(x + 17); }
        if x > 21 { v.push(x + 18); }
        if x > 22 { v.push(x + 19); }
        if x > 23 { v.push(x + 20); }
        if x > 24 { v.push(x + 21); }
        if x > 25 { v.push(x + 22); }
        if x > 26 { v.push(x + 23); }
        if x > 27 { v.push(x + 24); }
        if x > 28 { v.push(x + 25); }
        if x > 29 { v.push(x + 26); }
        if x > 30 { v.push(x + 27); }
        if x > 31 { v.push(x + 28); }
        if x > 32 { v.push(x + 29); }
        if x > 33 { v.push(x + 30); }
        if x > 34 { v.push(x + 31); }
        if x > 35 { v.push(x + 32); }
        if x > 36 { v.push(x + 33); }
        if x > 37 { v.push(x + 34); }
        if x > 38 { v.push(x + 35); }
        if x > 39 { v.push(x + 36); }
        if x > 40 { v.push(x + 37); }
        if x > 41 { v.push(x + 38); }
        if x > 42 { v.push(x + 39); }
    }
    #[inline(never)]
    pub fn p1(v: &mut Vec<u64>, x: u64) {
        if x > 10 { v.push(x + 0); }
        if x > 11 { v.push(x + 1); }
        if x > 12 { v.push(x + 2); }
        if x > 13 { v.push(x + 3); }
        if x > 14 { v.push(x + 4); }
        if x > 15 { v.push(x + 5); }
        if x > 16 { v.push(x + 6); }
        if x > 17 { v.push(x + 7); }
        if x > 18 { v.push(x + 8); }
        if x > 19 { v.push(x + 9); }
        if x > 20 { v.push(x + 10); }
        if x > 21 { v.push(x + 11); }
        if x > 22 { v.push(x + 12); }
        if x > 23 { v.push(x + 13); }
        if x > 24 { v.push(x + 14); }
        if x > 25 { v.push(x + 15); }
        if x > 26 { v.push(x + 16); }
        if x > 27 { v.push(x + 17); }
        if x > 28 { v.push(x + 18); }
        if x > 29 { v.push(x + 19); }
        if x > 30 { v.push(x + 20); }
        if x > 31 { v.push(x + 21); }
        if x > 32 { v.push(x + 22); }
        if x > 33 { v.push(x + 23); }
        if x > 34 { v.push(x + 24); }
        if x > 35 { v.push(x + 25); }
        if x > 36 { v.push(x + 26); }
        if x > 37 { v.push(x + 27); }
        if x > 38 { v.push(x + 28); }
        if x > 39 { v.push(x + 29); }
        if x > 40 { v.push(x + 30); }
        if x > 41 { v.push(x + 31); }
        if x > 42 { v.push(x + 32); }
        if x > 43 { v.push(x + 33); }
        if x > 44 { v.push(x + 34); }
        if x > 45 { v.push(x + 35); }
        if x > 46 { v.push(x + 36); }
        if x > 47 { v.push(x + 37); }
        if x > 48 { v.push(x + 38); }
        if x > 49 { v.push(x + 39); }
    }
    #[inline(never)]
    pub fn p2(v: &mut Vec<u64>, x: u64) {
        if x > 17 { v.push(x + 0); }
        if x > 18 { v.push(x + 1); }
        if x > 19 { v.push(x + 2); }
        if x > 20 { v.push(x + 3); }
        if x > 21 { v.push(x + 4); }
        if x > 22 { v.push(x + 5); }
        if x > 23 { v.push(x + 6); }
        if x > 24 { v.push(x + 7); }
        if x > 25 { v.push(x + 8); }
        if x > 26 { v.push(x + 9); }
        if x > 27 { v.push(x + 10); }
        if x > 28 { v.push(x + 11); }
        if x > 29 { v.push(x + 12); }
        if x > 30 { v.push(x + 13); }
        if x > 31 { v.push(x + 14); }
        if x > 32 { v.push(x + 15); }
        if x > 33 { v.push(x + 16); }
        if x > 34 { v.push(x + 17); }
        if x > 35 { v.push(x + 18); }
        if x > 36 { v.push(x + 19); }
        if x > 37 { v.push(x + 20); }
        if x > 38 { v.push(x + 21); }
        if x > 39 { v.push(x + 22); }
        if x > 40 { v.push(x + 23); }
        if x > 41 { v.push(x + 24); }
        if x > 42 { v.push(x + 25); }
        if x > 43 { v.push(x + 26); }
        if x > 44 { v.push(x + 27); }
        if x > 45 { v.push(x + 28); }
        if x > 46 { v.push(x + 29); }
        if x > 47 { v.push(x + 30); }
        if x > 48 { v.push(x + 31); }
        if x > 49 { v.push(x + 32); }
        if x > 50 { v.push(x + 33); }
        if x > 51 { v.push(x + 34); }
        if x > 52 { v.push(x + 35); }
        if x > 53 { v.push(x + 36); }
        if x > 54 { v.push(x + 37); }
        if x > 55 { v.push(x + 38); }
        if x > 56 { v.push(x + 39); }
    }
    #[inline(never)]
    pub fn p3(v: &mut Vec<u64>, x: u64) {
        if x > 24 { v.push(x + 0); }
        if x > 25 { v.push(x + 1); }
        if x > 26 { v.push(x + 2); }
        if x > 27 { v.push(x + 3); }
        if x > 28 { v.push(x + 4); }
        if x > 29 { v.push(x + 5); }
        if x > 30 { v.push(x + 6); }
        if x > 31 { v.push(x + 7); }
        if x > 32 { v.push(x + 8); }
        if x > 33 { v.push(x + 9); }
        if x > 34 { v.push(x + 10); }
        if x > 35 { v.push(x + 11); }
        if x > 36 { v.push(x + 12); }
        if x > 37 { v.push(x + 13); }
        if x > 38 { v.push(x + 14); }
        if x > 39 { v.push(x + 15); }
        if x > 40 { v.push(x + 16); }
        if x > 41 { v.push(x + 17); }
        if x > 42 { v.push(x + 18); }
        if x > 43 { v.push(x + 19); }
        if x > 44 { v.push(x + 20); }
        if x > 45 { v.push(x + 21); }
        if x > 46 { v.push(x + 22); }
        if x > 47 { v.push(x + 23); }
        if x > 48 { v.push(x + 24); }
        if x > 49 { v.push(x + 25); }
        if x > 50 { v.push(x + 26); }
        if x > 51 { v.push(x + 27); }
        if x > 52 { v.push(x + 28); }
        if x > 53 { v.push(x + 29); }
        if x > 54 { v.push(x + 30); }
        if x > 55 { v.push(x + 31); }
        if x > 56 { v.push(x + 32); }
        if x > 57 { v.push(x + 33); }
        if x > 58 { v.push(x + 34); }
        if x > 59 { v.push(x + 35); }
        if x > 60 { v.push(x + 36); }
        if x > 61 { v.push(x + 37); }
        if x > 62 { v.push(x + 38); }
        if x > 63 { v.push(x + 39); }
    }
    #[inline(never)]
    pub fn p4(v: &mut Vec<u64>, x: u64) {
        if x > 31 { v.push(x + 0); }
        if x > 32 { v.push(x + 1); }
        if x > 33 { v.push(x + 2); }
        if x > 34 { v.push(x + 3); }
        if x > 35 { v.push(x + 4); }
        if x > 36 { v.push(x + 5); }
        if x > 37 { v.push(x + 6); }
        if x > 38 { v.push(x + 7); }
        if x > 39 { v.push(x + 8); }
        if x > 40 { v.push(x + 9); }
        if x > 41 { v.push(x + 10); }
        if x > 42 { v.push(x + 11); }
        if x > 43 { v.push(x + 12); }
        if x > 44 { v.push(x + 13); }
        if x > 45 { v.push(x + 14); }
        if x > 46 { v.push(x + 15); }
        if x > 47 { v.push(x + 16); }
        if x > 48 { v.push(x + 17); }
        if x > 49 { v.push(x + 18); }
        if x > 50 { v.push(x + 19); }
        if x > 51 { v.push(x + 20); }
        if x > 52 { v.push(x + 21); }
        if x > 53 { v.push(x + 22); }
        if x > 54 { v.push(x + 23); }
        if x > 55 { v.push(x + 24); }
        if x > 56 { v.push(x + 25); }
        if x > 57 { v.push(x + 26); }
        if x > 58 { v.push(x + 27); }
        if x > 59 { v.push(x + 28); }
        if x > 60 { v.push(x + 29); }
        if x > 61 { v.push(x + 30); }
        if x > 62 { v.push(x + 31); }
        if x > 63 { v.push(x + 32); }
        if x > 64 { v.push(x + 33); }
        if x > 65 { v.push(x + 34); }
        if x > 66 { v.push(x + 35); }
        if x > 67 { v.push(x + 36); }
        if x > 68 { v.push(x + 37); }
        if x > 69 { v.push(x + 38); }
        if x > 70 { v.push(x + 39); }
    }
    #[inline(never)]
    pub fn p5(v: &mut Vec<u64>, x: u64) {
        if x > 38 { v.push(x + 0); }
        if x > 39 { v.push(x + 1); }
        if x > 40 { v.push(x + 2); }
        if x > 41 { v.push(x + 3); }
        if x > 42 { v.push(x + 4); }
        if x > 43 { v.push(x + 5); }
        if x > 44 { v.push(x + 6); }
        if x > 45 { v.push(x + 7); }
        if x > 46 { v.push(x + 8); }
        if x > 47 { v.push(x + 9); }
        if x > 48 { v.push(x + 10); }
        if x > 49 { v.push(x + 11); }
        if x > 50 { v.push(x + 12); }
        if x > 51 { v.push(x + 13); }
        if x > 52 { v.push(x + 14); }
        if x > 53 { v.push(x + 15); }
        if x > 54 { v.push(x + 16); }
        if x > 55 { v.push(x + 17); }
        if x > 56 { v.push(x + 18); }
        if x > 57 { v.push(x + 19); }
        if x > 58 { v.push(x + 20); }
        if x > 59 { v.push(x + 21); }
        if x > 60 { v.push(x + 22); }
        if x > 61 { v.push(x + 23); }
        if x > 62 { v.push(x + 24); }
        if x > 63 { v.push(x + 25); }
        if x > 64 { v.push(x + 26); }
        if x > 65 { v.push(x + 27); }
        if x > 66 { v.push(x + 28); }
        if x > 67 { v.push(x + 29); }
        if x > 68 { v.push(x + 30); }
        if x > 69 { v.push(x + 31); }
        if x > 70 { v.push(x + 32); }
        if x > 71 { v.push(x + 33); }
        if x > 72 { v.push(x + 34); }
        if x > 73 { v.push(x + 35); }
        if x > 74 { v.push(x + 36); }
        if x > 75 { v.push(x + 37); }
        if x > 76 { v.push(x + 38); }
        if x > 77 { v.push(x + 39); }
    }
}
/// Every function the driver keeps reachable.
pub fn all() -> [usize; 12] {
    [sa as *const () as usize, sb as *const () as usize, sc as *const () as usize, sd as *const () as usize, se as *const () as usize, sf as *const () as usize, pad::p0 as *const () as usize, pad::p1 as *const () as usize, pad::p2 as *const () as usize, pad::p3 as *const () as usize, pad::p4 as *const () as usize, pad::p5 as *const () as usize]
}
