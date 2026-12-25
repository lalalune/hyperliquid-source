//! The states and the store of the fast engine.
use super::*;

pub struct Dir([u64; 64], Owned);
pub struct Dbs([u64; 64], Owned);
pub fn fast_dir() -> Dir {
    dir()
}
#[inline(never)]
fn dir() -> Dir {
    work(&0u8);
    some()
}
pub fn open(dir: Dir) -> Dbs {
    open_dir(dir)
}
#[inline(never)]
fn open_dir(dir: Dir) -> Dbs {
    work(&dir);
    black_box(dir);
    some()
}

/// State in use, 0x42c8 bytes.
#[repr(C)]
pub struct State { a: P1, b: [u64; 2137 - PART] }
#[repr(C)]
struct Head { a: [u64; 5], height: u64 }
impl State {
    #[inline(always)]
    pub fn height(&self) -> u64 {
        unsafe { (*(self as *const State).cast::<Head>()).height }
    }
    pub fn with_dbs(&self, dbs: Dbs) -> State {
        copy(self, dbs)
    }
}
#[inline(never)]
fn copy(state: &State, dbs: Dbs) -> State {
    work(state);
    black_box((state, dbs));
    some()
}

/// State of the fast engine, 0x4e38 bytes.
#[repr(C)]
pub struct Fast { a: P2, b: [u64; 2503 - PART] }
impl Fast {
    #[inline(always)]
    pub fn height(&self) -> u64 {
        unsafe { (*(self as *const Fast).cast::<Head>()).height }
    }
}
/// What the caller gives for the fast engine, 0xb70 bytes.
#[repr(C)]
pub struct Setup { a: P3, b: [u64; 366 - PART] }
pub fn fast(state: Box<State>, setup: Setup) -> Box<Fast> {
    build(state, setup)
}
#[inline(never)]
fn build(state: Box<State>, setup: Setup) -> Box<Fast> {
    work(&setup);
    black_box((state, setup));
    some()
}
