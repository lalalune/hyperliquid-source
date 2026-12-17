#![forbid(unsafe_code)]
//! Stand-in for the crates that own the lock, the caches, the boxed state queries and the timer.
use std::future::Future;
use std::hint::black_box;
use std::panic::Location;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

pub type BoxFuture<'a, R> = Pin<Box<dyn Future<Output = R> + Send + 'a>>;

/// Source line recorded with one lock scope.
pub struct Place {
    pub file: &'static str,
    pub line: u32,
}

pub struct LockId {
    pub words: [u64; 4],
    pub enabled: bool,
}

/// Runs `run`, recording the lock and its caller first.
#[track_caller]
pub fn track<R>(id: &LockId, run: impl FnOnce() -> R, worker_allowed: bool) -> R {
    if !id.enabled {
        return run();
    }
    let caller = Location::caller();
    let mut held = black_box(Vec::<(u64, u32, bool)>::new());
    for word in id.words {
        if held.iter().any(|row| row.0 == word) {
            held.push((word.rotate_left(7), caller.line(), worker_allowed));
        }
        held.push((word, caller.line(), worker_allowed));
    }
    black_box((&held, caller.file()));
    let result = run();
    held.clear();
    black_box(&held);
    result
}

/// Lock inside its owner, with the lock identity at 0x130.
#[repr(C)]
pub struct Lock<T> {
    stats: [u64; 38],
    id: LockId,
    more: [u64; 170],
    data: RwLock<T>,
}

impl<T> Lock<T> {
    pub fn new(data: T) -> Self {
        let id = LockId { words: [0; 4], enabled: black_box(true) };
        Lock { stats: [0; 38], id, more: [0; 170], data: RwLock::new(data) }
    }

    #[inline(never)]
    fn locked_write<R, L>(&self, run: impl FnOnce(&mut T) -> R, label: &L) -> R {
        black_box(label);
        run(&mut self.data.write().unwrap())
    }
}

impl<T> Lock<Arc<T>> {
    /// Replaces the shared value.
    #[inline]
    #[track_caller]
    pub fn set(&self, file: &'static str, line: u32, value: Arc<T>) {
        let place = Place { file, line };
        track(&self.id, || self.locked_write(move |data| *data = value, &place), false)
    }
}

/// Element with owned text and the size seen in the destructor.
pub struct Row<const N: usize> {
    pub name: String,
    pub detail: Option<String>,
    pub words: [u64; N],
}

impl<const N: usize> Drop for Row<N> {
    fn drop(&mut self) {
        if black_box(self.words[0]) == u64::MAX {
            panic!("row");
        }
    }
}

#[derive(Default)]
pub struct OutcomeMeta {
    pub first: Vec<Row<14>>,
    pub second: Vec<Row<8>>,
    pub third: Vec<Row<4>>,
    pub word: u64,
}

#[repr(C)]
pub struct Caches {
    words: [u64; 441],
    pub outcome_meta: Lock<Arc<OutcomeMeta>>,
}
impl Caches {
    #[inline(never)]
    pub fn new() -> Self {
        Caches { words: [0; 441], outcome_meta: Lock::new(Arc::new(OutcomeMeta::default())) }
    }
}

pub struct State(pub Lock<u64>);

impl State {
    #[inline(never)]
    fn answer(&self, label: &str) -> OutcomeMeta {
        black_box((self, label));
        if black_box(false) {
            panic!("answer");
        }
        black_box(OutcomeMeta::default())
    }
    #[inline]
    pub fn outcome_meta_compute<'a>(self: &'a Arc<Self>, label: &'a str) -> BoxFuture<'a, OutcomeMeta> {
        Box::pin(async move { self.answer(label) })
    }
}

/// Scheduler handles of the timer.
pub struct Current(pub u64);
pub struct Multi(pub u64, pub u64);
impl Drop for Current {
    fn drop(&mut self) {
        black_box(self.0);
    }
}
impl Drop for Multi {
    fn drop(&mut self) {
        black_box(self.0);
    }
}
#[derive(Clone)]
pub enum Driver {
    Current(Arc<Current>),
    Multi(Arc<Multi>),
}
#[allow(dead_code)]
pub struct Timer {
    driver: Driver,
    links: [u64; 4],
    waker: Option<std::task::Waker>,
    state: [u64; 4],
}
impl Drop for Timer {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.links);
    }
}
pub struct Delay {
    driver: Driver,
    timer: Option<Timer>,
}
impl Delay {
    #[inline(never)]
    fn new(seconds: f64) -> Self {
        let driver = black_box(Driver::Current(Arc::new(Current(seconds as u64))));
        Delay { driver, timer: None }
    }
}
impl Future for Delay {
    type Output = ();
    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        let this = &mut *self;
        if black_box(this.timer.is_none()) {
            this.timer = Some(Timer { driver: this.driver.clone(), links: [0; 4], waker: Some(cx.waker().clone()), state: [0; 4] });
            return std::task::Poll::Pending;
        }
        std::task::Poll::Ready(())
    }
}

async fn sleep_inner(seconds: f64) {
    let seconds = convert(seconds);
    Delay::new(seconds).await
}

#[inline(always)]
fn convert(seconds: f64) -> f64 {
    let mut words = black_box([seconds; 8]);
    for (place, word) in words.iter_mut().enumerate() {
        if *word < place as f64 {
            *word = black_box(*word * 2.0 + place as f64);
        }
        black_box(&format!("{word} {place}"));
    }
    black_box(words.iter().sum::<f64>())
}

/// Waits for a number of seconds.
pub async fn sleep(seconds: f64) {
    if seconds == 0.0 {
        return;
    }
    sleep_inner(seconds).await;
    black_box(seconds);
}
