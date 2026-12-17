#![allow(dead_code)]
use std::{
    fmt::{self, Display, Formatter},
    sync::atomic::AtomicU64,
};
#[repr(u8)]
pub enum Failure {
    Other([u8; 7], u64, [u64; 7]) = 0,
    Missing(u64) = 40,
    Last = 45,
}
#[repr(C)]
pub struct State {
    stakes: Store,
    jailed: Store,
    other: [u64; 2],
    execution: Round,
    warnings: AtomicU64,
}
#[repr(C)]
struct Store {
    index: [u64; 4],
    base: u64,
}
mod history;
use history::{History, Window};
#[cfg(jailed)]
type Set = [u64; 3];
#[cfg(not(jailed))]
type Set = [u64; 7];
impl History<Set> for Store {
    fn base(&self) -> u64 {
        self.base
    }
    #[inline(never)]
    fn through(&self, q: u64) -> Window<'_, Set> {
        unsafe { restrict(self, q) }
    }
}
unsafe extern "Rust" {
    fn restrict(s: &Store, q: u64) -> Window<'_, Set>;
}
#[repr(C)]
#[derive(Default)]
struct Level(Option<&'static str>, bool, bool, bool, bool, bool, bool);
unsafe extern "Rust" {
    fn log(level: Level, message: fmt::Arguments<'_>, src: &std::panic::Location<'_>);
}
#[inline(always)]
fn level() -> Level {
    let mut lv = Level::default();
    lv.1 = true;
    lv
}
struct Msg<'a>(fmt::Arguments<'a>);
impl Display for Msg<'_> {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        self.0.fmt(f)
    }
}
#[repr(transparent)]
#[derive(Copy, Clone)]
pub struct Round(u64);
#[repr(transparent)]
pub struct Commit(std::cell::Cell<u64>);
impl Commit {
    #[inline(always)]
    fn value(&self) -> u64 {
        self.0.get()
    }
}
impl Display for Commit {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        fmt::Debug::fmt(&self.0.get(), f)
    }
}
impl Display for Round {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        self.0.fmt(f)
    }
}
#[unsafe(no_mangle)]
pub fn lookup(s: &State, round: Commit) -> Result<&Set, Failure> {
    #[cfg(jailed)]
    let (label, get) = ("jailed validators", || &s.jailed);
    #[cfg(not(jailed))]
    let (label, get) = ("stakes", || &s.stakes);
    history::lookup(
        || round.value(),
        s.stakes.base,
        || s.execution.0,
        &s.warnings,
        |limit| {
            let limit = Round(limit);
            unsafe {
                log(
                    level(),
                    format_args!(
                        "{} @@ [committed_round: {}] @ [final_until: {}] @ [self.execution_round: {}]",
                        Msg(format_args!(
                            "Querying {} for high round, is execution behind?",
                            label
                        )),
                        &round,
                        &limit,
                        &s.execution
                    ),
                    std::panic::Location::caller(),
                )
            }
        },
        get,
        Failure::Missing,
    )
}
