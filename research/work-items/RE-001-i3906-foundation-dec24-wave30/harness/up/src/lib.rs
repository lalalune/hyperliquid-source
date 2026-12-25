//! 0x5a4a630: drop of a future that waits for another one with a time limit. The future is a real `async fn`; the compiler
//! generates the compared function. Names, and what the captured numbers mean, are not known. MIT.
#![allow(dead_code, unused_variables)]
mod inner;
mod timer;
use inner::request;
use std::{any::Any, future::Future, time::Duration};
use timer::timeout;

#[derive(Clone, Copy)]
pub struct Seconds(u64);
impl Seconds {
    fn is_zero(&self) -> bool {
        self.0 == 0
    }
    fn get(&self) -> Duration {
        Duration::from_secs(self.0)
    }
}

#[inline(never)]
fn log(x: u64) {
    println!("{x}")
}

/// `f` is moved only when there is a limit. That gives the drop flag which 0x5a4a630 clears at +0x1c81 and +0xde9.
async fn limited<F: Future>(f: F, copied: [u64; 6], limit: Seconds, report: bool) -> Option<F::Output> {
    if limit.is_zero() {
        return None;
    }
    let r = timeout(limit.get(), f).await;
    if report {
        log(1)
    }
    r
}

// Four plain functions around the inner request. Their arguments have the sizes that the offsets in the node ask for.
async fn level1(t: impl Future<Output = u64>, a: [u64; 1]) -> u64 {
    limited(t, [1, 2, 3, 4, 5, a[0]], Seconds(a[0]), a[0] == 3).await.unwrap_or(4)
}
async fn level2(a: [u64; 11]) -> u64 {
    level1(request(a[0]), [a[0]; 1]).await
}
async fn level3(a: [u64; 3]) -> u64 {
    level2([a[0]; 11]).await
}
async fn level4(a: [u64; 3]) -> u64 {
    let k = a[0] as u32 & 3;
    let l = a[1] as u32 & 5;
    level3([a[0]; 3]).await + k as u64 + l as u64
}

/// Users of the two futures and of their timers, so that the drops of the timers stay functions of their own.
#[inline(never)]
pub fn outer(a: u64) -> Box<dyn Any> {
    Box::new(limited(level4([a; 3]), [1, 2, 3, 4, 5, a], Seconds(a), a == 3))
}
#[inline(never)]
pub fn leaf(a: u64) -> Box<dyn Any> {
    Box::new(limited(request(a), [1, 2, 3, 4, 5, a], Seconds(a), a == 3))
}
#[inline(never)]
pub fn timer1(a: u64) -> Box<dyn Any> {
    Box::new(timeout(Duration::from_secs(a), request(a)))
}
#[inline(never)]
pub fn timer2(a: u64) -> Box<dyn Any> {
    Box::new(timeout(Duration::from_secs(a), level4([a; 3])))
}
#[inline(never)]
pub fn keep() -> usize {
    outer as usize ^ leaf as usize ^ timer1 as usize ^ timer2 as usize
}
