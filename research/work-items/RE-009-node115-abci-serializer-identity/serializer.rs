#![forbid(unsafe_code)]
use serde::Serialize;
use std::{hint::black_box, path::Path, sync::LazyLock, time::Instant};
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
#[repr(C)]
pub struct Job<'a>(&'a Engine, &'a str);
#[repr(C)]
struct Snapshot<'a>(&'a State);

// The exchange body is a separate reconstruction target. Keep this probe
// incapable of emitting a partial state file.
impl Serialize for State {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        black_box((self, serializer));
        Err(serde::ser::Error::custom("opaque exchange"))
    }
}
impl Serialize for Snapshot<'_> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        black_box(self);
        black_box(&serializer);
        let mut state = serializer.serialize_struct("State", 1)?;
        state.serialize_field("exchange", self.0)?;
        state.end()
    }
}
#[inline(never)]
fn map_error<T: std::error::Error + Send + Sync + 'static>(path: &&str, e: T) -> anyhow::Error {
    anyhow::anyhow!("savep {}: {}", path, e)
}
#[inline(always)]
fn save(s: &Snapshot, path: &str) -> anyhow::Result<()> {
    let err = |e| map_error(&path, e);
    if path == "/dev/null" {
        return Ok(());
    }
    let bytes = if Path::new(path)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("rmp"))
    {
        rmp_serde::to_vec_named(s).map_err(err)?
    } else {
        serde_json::to_vec_pretty(s).map_err(|e| map_error(&path, e))?
    };
    bridge::prepare(path)?;
    bridge::write(&bytes, path)
}
use std::fmt;
struct Quoted<T>(T);
impl<T: fmt::Debug> fmt::Display for Quoted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}
#[inline(never)]
pub fn encode(job: Job) {
    let Job(engine, file) = job;
    let start = Instant::now();
    let height = engine.0.height;
    let s = Snapshot(&engine.0);
    save(&s, file).unwrap();
    let time = start.elapsed().as_secs_f64();
    let elapsed = if time.is_finite() { time } else { 0.0 };
    print!(
        "{} WARN >>> {} @@ {} @@ [height: {}] @ [elapsed: {}]\n\n",
        timestamp(),
        CONFIG.as_str(),
        L(format_args!("serialized abci state")),
        L(Quoted(&height)),
        L(Quoted(&elapsed))
    );
}
#[inline(always)]
fn timestamp() -> impl std::fmt::Display {
    bridge::now().format("%Y-%m-%dT%H:%M:%S%.3fZ")
}
fn main() {
    black_box(encode as fn(Job));
}
