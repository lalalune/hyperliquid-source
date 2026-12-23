//! Shared helpers as the disabler uses them. Only the call shapes are claimed.
use std::{future::Future, hint::black_box, panic::Location, pin::Pin, sync::Once, time::Duration};

extern "Rust" {
    /// Opaque work that may unwind. Defined by the binary.
    fn opaque(p: *const u8);
}

/// The outer and inner delay futures of src/net-utils/src/tcp/listener.rs.
pub async fn sleep_seconds(seconds: f64) {
    match &seconds {
        0.0 => (),
        delay => wait(*delay).await,
    }
}

async fn wait(seconds: f64) {
    tokio::time::sleep(Duration::from_secs_f64(seconds)).await;
}

pub type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

static INIT: Once = Once::new();

#[inline(never)]
fn observers() {
    unsafe { opaque(std::ptr::null()) }
}

/// Stand-in for 0x15d6730.
#[inline(never)]
fn spawn_boxed(name: &str, forever: bool, task: Task) {
    unsafe { opaque(name.as_ptr()) };
    let _task = black_box((name.to_owned(), forever, task));
}

pub fn spawn<F: Future<Output = ()> + Send + 'static>(name: &str, task: F) {
    launch(name, Box::pin(task))
}

/// Not generic, so the private static and the private helper stay hidden.
pub fn launch(name: &str, task: Task) {
    INIT.call_once(|| observers());
    spawn_boxed(name, true, task)
}

/// Another user of the helper keeps its arguments variable.
#[inline(never)]
pub fn other_spawn(name: &str, forever: bool, task: Task) {
    spawn_boxed(name, forever, task)
}

pub struct LockId {
    inner: Identity,
    tracked: bool,
}

struct Identity {
    file: &'static str,
    line: u32,
    serial: u64,
}

impl Drop for LockId {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { opaque(self as *const _ as *const u8) }
    }
}

impl LockId {
    /// Too large to inline, as 0x4f16fb0 and 0x4f28340 are. The body is not claimed.
    #[track_caller]
    pub fn scope<R>(&self, run: impl FnOnce() -> R, allow_rayon: bool) -> R {
        if !self.tracked {
            return run();
        }
        let at = Location::caller();
        self.report(at, allow_rayon, 3);
        self.report(at, allow_rayon, 5);
        self.report(at, allow_rayon, 7);
        self.report(at, allow_rayon, 9);
        let value = run();
        self.report(at, allow_rayon, 11);
        value
    }

    #[inline(always)]
    fn report(&self, at: &Location, allow_rayon: bool, salt: u32) {
        let id = &self.inner;
        let text = format!(
            "{}{}{}{}{}{}{}{}",
            id.file, id.line, id.serial, at.file(), allow_rayon, at.line(), at.column(), id.line ^ salt
        );
        unsafe { opaque(text.as_ptr()) };
    }
}

/// 24 bytes with the tag first, as built on the stack before each scope.
pub enum Operation {
    Name(&'static str),
    Other(&'static str),
}

pub struct Field(pub u64);

impl Drop for Field {
    fn drop(&mut self) {
        unsafe { opaque(self as *const _ as *const u8) }
    }
}

/// 0xb28 bytes. Only the value, the lock id at +0x130 and the size are known.
#[repr(C)]
pub struct Lock<T> {
    pub value: T,
    pub id: LockId,
    pub rest: [Field; 9],
    pub pad: [u64; 0x9d0 / 8 - 9],
}

impl<T> Lock<T> {
    #[track_caller]
    #[inline(always)]
    pub fn read<R>(&self, name: &'static str, run: impl FnOnce(&T) -> R) -> R {
        let operation = Operation::Name(name);
        self.id.scope(|| timed(self, run, &operation), false)
    }
}

#[inline(never)]
fn timed<T, R>(lock: &Lock<T>, run: impl FnOnce(&T) -> R, operation: &Operation) -> R {
    unsafe { opaque(operation as *const _ as *const u8) };
    run(&lock.value)
}

pub mod time {
    use chrono::{NaiveDateTime, TimeDelta, Utc};
    pub fn now() -> NaiveDateTime { Utc::now().naive_utc() }
    pub fn seconds(d: TimeDelta) -> f64 { d.num_seconds() as f64 + d.subsec_nanos() as f64 / 1e9 }
    /// Seconds from `from` to `to`, zero if `to` is earlier.
    pub fn until(to: NaiveDateTime, from: NaiveDateTime) -> f64 {
        if to < from { return 0.0; }
        finite(seconds(to - from).max(0.0)).unwrap_or(0.0)
    }
    fn finite(s: f64) -> Result<f64, ()> { if s.is_finite() { Ok(s) } else { Err(()) } }
}
pub fn spawn_optional<F: Future<Output = ()> + Send + 'static>(name: Option<&str>, task: F) {
    let task: Task = Box::pin(task);
    match name { Some(name) => launch(name, task), None => other_spawn("", false, task) }
}

/// Stand-in for the spawn wrapper 0x15d6ef0: an optional task name and a boxed task.
#[inline(never)]
pub fn spawn_named(name: Option<&str>, task: Task) {
    match name { Some(name) => launch(name, task), None => other_spawn("", false, task) }
}

/// Keeps a module large enough for a codegen unit of its own.
#[macro_export]
macro_rules! filler {
    ($($name:ident $n:literal)*) => { $(
        #[inline(never)]
        pub fn $name(a: &mut Vec<String>, b: u64) -> String {
            let mut out = format!("{}-{:?}", $n, a);
            for (i, x) in a.iter_mut().enumerate() {
                if x.len() as u64 > b + $n { x.push_str(&format!("{i}/{b}")); } else { out.push_str(x); }
            }
            a.sort();
            a.push(format!("{b}{out}"));
            out
        }
    )* };
}
