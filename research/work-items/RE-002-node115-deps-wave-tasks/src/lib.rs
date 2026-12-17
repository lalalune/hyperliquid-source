//! Tokio tasks whose futures and outputs have the sizes seen in node #115.
use std::{future::Future, hint::black_box, pin::Pin};
pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub(crate) trait Make: Send + 'static {
    fn make(n: u64) -> Self;
}
impl Make for () { fn make(_: u64) {} }
impl Make for u64 { fn make(n: u64) -> u64 { n } }
impl Make for String { fn make(n: u64) -> String { n.to_string() } }
impl Make for Vec<u64> { fn make(n: u64) -> Vec<u64> { vec![n] } }
impl<const N: usize> Make for [u64; N] { fn make(n: u64) -> Self { [n; N] } }
impl Make for BoxError { fn make(n: u64) -> Self { n.to_string().into() } }
impl Make for std::io::Error { fn make(n: u64) -> Self { std::io::Error::other(n.to_string()) } }
impl<T: Make> Make for Option<T> { fn make(n: u64) -> Self { (n > 1).then(|| T::make(n)) } }
impl<T: Make, E: Make> Make for Result<T, E> {
    fn make(n: u64) -> Self { if n > 1 { Ok(T::make(n)) } else { Err(E::make(n)) } }
}

/// An opaque call that may unwind, so that callers keep their cleanup paths.
pub(crate) fn touch(state: &mut [u64]) { black_box(check as fn(&mut [u64]))(state); }
fn check(state: &mut [u64]) { assert!(!state.is_empty()); }

pub(crate) type Joined = Vec<Pin<Box<dyn Future<Output = ()>>>>;
pub(crate) fn keep<O: Make>(handles: &mut Joined, task: tokio::task::JoinHandle<O>) {
    handles.push(Box::pin(async move { drop(black_box(task.await)); }));
}
#[inline(never)]
pub(crate) fn one<O: Make>(handles: &mut Joined, work: impl Future<Output = O> + Send + 'static) { keep(handles, tokio::spawn(work)); }
/// Spawns every output kind from the `sizes!` macro of the calling module.
macro_rules! outputs { ($($name:ident $out:ty;)*) => {
    $(sizes!(h n $name $out);)*
    pub(crate) fn all(n: u64) -> super::Joined {
        let mut h = super::Joined::new();
        $($name(&mut h, n);)*
        h
    }
} }
macro_rules! kinds { () => { outputs! {
    unit ();
    word u64;
    text String;
    two [u64; 2];
    four [u64; 4];
    boxed Result<(), BoxError>;
    io Result<(), std::io::Error>;
    message Result<(), String>;
    word_or_message Result<u64, String>;
    list_or_io Result<Vec<u64>, std::io::Error>;
    maybe_four Option<[u64; 4]>;
} } }
#[cfg(feature = "blocks")]
#[path = "blocks.rs"]
mod tasks;
#[cfg(not(feature = "blocks"))]
#[path = "structs.rs"]
mod tasks;
use tasks::all;

fn drive(rt: tokio::runtime::Runtime, n: u64) -> usize {
    rt.block_on(async {
        let tasks = all(n);
        let count = tasks.len();
        for task in tasks { task.await; }
        count
    })
}
pub fn run(n: u64) {
    drive(tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap(), n);
    drive(tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap(), n);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_task_finishes_on_both_schedulers() {
        let one = drive(tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap(), 3);
        let many = drive(tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap(), 4);
        // Eleven output kinds; the hand-written style adds one aligned blocking task to each.
        let each = if cfg!(feature = "blocks") { 49 } else { 50 };
        assert_eq!((one, many), (11 * each, 11 * each));
    }
}
