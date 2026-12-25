use crate::*;
use crate::r291::*;
pub struct Clo2 { pub h: Option<Box<str>>, pub a: Arc<P2> }
#[inline(never)]
pub fn work(c: Clo2) -> Ok2 { black_box(c); black_box(None).unwrap() }
#[inline(never)]
pub fn spawn(c: Clo2) -> tokio::task::JoinHandle<Ok2> { tokio::task::spawn_blocking(move || work(c)) }
pub fn go() -> usize { black_box(spawn as fn(Clo2) -> tokio::task::JoinHandle<Ok2>) as usize }
