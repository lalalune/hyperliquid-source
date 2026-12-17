#![forbid(unsafe_code)]
use std::{hint::black_box, sync::LazyLock};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
use limited_display::LimitedDisplay as L;
static CONFIG: LazyLock<String> = LazyLock::new(bridge::init);
#[repr(C)]
pub struct State {
    head: [u64; 5],
    height: u64,
}
pub struct Engine(Box<State>);
pub type Output = (Vec<u8>, (Vec<u8>, usize));
#[inline(never)]
fn path(parts: &[&str; 1]) -> String {
    parts.join("/")
}
#[inline(never)]
fn write(request: &(&Engine, &Option<u64>, &String), flag: bool) -> Output {
    assert!(black_box(flag));
    black_box(request);
    black_box((Vec::new(), (Vec::new(), 0)))
}

use std::fmt;
struct Quoted<T>(T);
impl<T: fmt::Debug> fmt::Display for Quoted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}
#[path = "../../../src/node115-abci/src/state/publication.rs"]
mod publication;
impl publication::SnapshotPublisher for Engine {
    type Filename = String;
    type First = Vec<u8>;
    type Second = (Vec<u8>, usize);
    type Error = anyhow::Error;
    #[inline(always)]
    fn height(&self) -> u64 {
        self.0.height
    }
    #[inline(always)]
    fn periodic(&self, height: u64) -> (String, String) {
        bridge::periodic(height)
    }
    #[inline(always)]
    fn path(&self, parts: &[&str; 1]) -> String {
        path(parts)
    }
    #[inline(always)]
    fn write(&self, periodic: &String) -> Output {
        let count: Option<u64> = None;
        write(&(self, &count, periodic), true)
    }
    #[inline(always)]
    fn prepare(&self, directory: &str) -> anyhow::Result<()> {
        bridge::prepare(directory)
    }
    #[inline(always)]
    fn link(&self, periodic: &str, destination: &str) -> anyhow::Result<()> {
        bridge::link(periodic, destination)
    }
    #[inline(always)]
    fn linked(&self, desc: &&str, periodic_fln: &String, fln: &String, height: &u64) {
        print!(
            "{} WARN >>> {} @@ {} @@ [desc: {}] @ [periodic_fln: {}] @ [fln: {}] @ [height: {}]\n\n",
            timestamp(),
            CONFIG.as_str(),
            L(format_args!("linked abci state")),
            L(Quoted(desc)),
            L(Quoted(periodic_fln)),
            L(Quoted(fln)),
            L(Quoted(height))
        );
    }
}
#[inline(never)]
pub fn publish(engine: &Engine, desc: &str) -> Output {
    publication::publish_snapshot(engine, desc)
}
#[inline(always)]
fn timestamp() -> impl std::fmt::Display {
    bridge::now().format("%Y-%m-%dT%H:%M:%S%.3fZ")
}
fn main() {
    black_box(publish as fn(&Engine, &str) -> Output);
    black_box(path as *const ());
    black_box(write as *const ());
}
