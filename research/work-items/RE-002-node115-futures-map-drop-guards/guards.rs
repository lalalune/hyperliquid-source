use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub enum Map<Fut, F> { Incomplete { future: Fut, f: F }, Complete }
impl<Fut: Future + Unpin, F: FnOnce(Fut::Output) -> T + Unpin, T> Future for Map<Fut, F> {
    type Output = T;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        match &mut *self {
            Map::Incomplete { future, .. } => {
                let o = match Pin::new(future).poll(cx) { Poll::Ready(o) => o, Poll::Pending => return Poll::Pending };
                match std::mem::replace(&mut *self, Map::Complete) { Map::Incomplete { f, .. } => Poll::Ready(f(o)), Map::Complete => unreachable!() }
            }
            Map::Complete => panic!("Map must not be polled after it returned Poll::Ready"),
        }
    }
}

#[repr(u32)]
pub enum Three { A(String, Vec<u64>), B(Vec<u8>, String, String), C(Box<[u64; 4]>, String) }
impl Future for Three {
    type Output = usize;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<usize> {
        Poll::Ready(match &*self { Three::A(s, _) => s.len(), Three::B(v, _, _) => v.len(), Three::C(b, _) => b[0] as usize })
    }
}
#[repr(u32)]
pub enum Nine { A(String), B(Vec<u8>), C(Box<u64>), D(String), E(Vec<u16>), F(Box<u32>), G(String), H(Vec<u32>), I(Box<u16>) }
impl Future for Nine {
    type Output = usize;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<usize> {
        Poll::Ready(match &*self { Nine::A(s) | Nine::D(s) | Nine::G(s) => s.len(), Nine::B(v) => v.len(), Nine::E(v) => v.len(), Nine::H(v) => v.len(),
            Nine::C(b) => **b as usize, Nine::F(b) => **b as usize, Nine::I(b) => **b as usize })
    }
}
pub struct Raw(pub std::mem::MaybeUninit<Vec<String>>);
impl Drop for Raw { fn drop(&mut self) { unsafe { self.0.assume_init_drop() } } }
pub struct Flagged { pub a: Raw, pub b: Raw, pub c: Raw, pub d: Raw, pub e: u64, pub flag: bool }
impl Future for Flagged {
    type Output = usize;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<usize> { Poll::Ready(self.e as usize + self.flag as usize) }
}

pub fn two3(i: Three) -> Pin<Box<dyn Future<Output = usize> + Send>> { Box::pin(Map::Incomplete { future: Map::Incomplete { future: i, f: |x: usize| x + 1 }, f: |x: usize| x * 3 }) }
pub fn two9(i: Nine) -> Pin<Box<dyn Future<Output = usize> + Send>> { Box::pin(Map::Incomplete { future: Map::Incomplete { future: i, f: |x: usize| x + 1 }, f: |x: usize| x * 3 }) }
pub fn one(i: Flagged) -> Pin<Box<dyn Future<Output = usize> + Send>> { Box::pin(Map::Incomplete { future: i, f: |x: usize| x + 1 }) }

#[inline(never)] pub fn d3(i: Three, j: Three, k: Three) { drop(j); drop(i); drop(k) }
#[inline(never)] pub fn d9(i: Nine, j: Nine, k: Nine) { drop(j); drop(i); drop(k) }
#[inline(never)] pub fn df(i: Flagged, j: Flagged, k: Flagged) { drop(j); drop(i); drop(k) }
