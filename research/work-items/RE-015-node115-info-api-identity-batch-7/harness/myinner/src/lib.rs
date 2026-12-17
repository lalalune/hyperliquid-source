#![forbid(unsafe_code)]
//! Stand-in for the crates that own the lock, the clock, the cache and the boxed state queries.
use chrono::{NaiveDateTime, TimeDelta};
use std::collections::HashMap;
use std::future::Future;
use std::hint::black_box;
use std::panic::Location;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

pub type BoxFuture<'a, R> = Pin<Box<dyn Future<Output = R> + Send + 'a>>;
pub type Address = [u8; 20];

/// Current time without a zone.
#[inline]
pub fn now() -> NaiveDateTime {
    chrono::Utc::now().naive_utc()
}

/// `time` plus whole seconds, clamped to the last representable time.
pub fn saturating_add(time: &NaiveDateTime, delta: TimeDelta) -> NaiveDateTime {
    time.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX)
}

/// Hour of the day.
pub fn hour(time: &NaiveDateTime) -> u8 {
    checked(u8::try_from(chrono::Timelike::hour(time)).unwrap()).unwrap()
}

fn checked(hour: u8) -> Result<u8, String> {
    if hour > 24 {
        return Err(format!("hour out of range: {hour}"));
    }
    Ok(hour)
}

/// Name recorded with one lock scope.
pub enum Label {
    Name(&'static str),
    Pair(u64, u64),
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
        Lock { stats: [0; 38], id: LockId { words: [0; 4], enabled: black_box(true) }, more: [0; 170], data: RwLock::new(data) }
    }

    #[inline]
    #[track_caller]
    pub fn read<R>(&self, label: &'static str, run: impl FnOnce(&T) -> R) -> R {
        let label = Label::Name(label);
        track(&self.id, || self.locked_read(run, &label), false)
    }

    #[inline]
    #[track_caller]
    pub fn write<R>(&self, label: &'static str, run: impl FnOnce(&mut T) -> R) -> R {
        let label = Label::Name(label);
        track(&self.id, || self.locked_write(run, &label), false)
    }

    #[inline(never)]
    fn locked_read<R>(&self, run: impl FnOnce(&T) -> R, label: &Label) -> R {
        black_box(label);
        run(&self.data.read().unwrap())
    }

    #[inline(never)]
    fn locked_write<R>(&self, run: impl FnOnce(&mut T) -> R, label: &Label) -> R {
        black_box(label);
        run(&mut self.data.write().unwrap())
    }
}

/// Role of one address; the cache stores it with its request count and time.
#[derive(Clone, Copy)]
pub enum Role {
    Missing,
    User,
    Vault,
    Agent(Address),
    SubAccount(Address),
}

#[derive(Clone, Copy)]
pub struct Cached {
    pub count: u64,
    pub time: NaiveDateTime,
    pub role: Role,
}

#[repr(C)]
pub struct Caches {
    pub roles: Lock<HashMap<Address, Cached>>,
}
impl Caches {
    pub fn new() -> Self {
        Caches { roles: Lock::new(HashMap::new()) }
    }
}

#[repr(C)]
pub struct Handler {
    pub state: Arc<Lock<u64>>,
    pub caches: Arc<Caches>,
}

/// The byte the node keeps at 0x28 of each boxed query: dropped without any code.
struct Flag(#[allow(dead_code)] bool);
impl Drop for Flag {
    #[inline(always)]
    fn drop(&mut self) {}
}

#[inline(never)]
fn answer(state: &Lock<u64>, user: &Address, label: &str) -> Role {
    black_box((state, user, label));
    if black_box(false) {
        panic!("answer");
    }
    black_box(Role::User)
}

impl Handler {
    #[inline(never)]
    fn load_user_role<'a>(&'a self, user: Address, label: &'a str) -> BoxFuture<'a, Role> {
        Box::pin(async move { answer(&self.state, &user, label) })
    }
    #[inline]
    pub fn user_role<'a>(&'a self, user: Address, label: &'a str) -> BoxFuture<'a, Role> {
        Box::pin(async move {
            let this = self;
            let _flag = Flag(false);
            let label = label;
            let user = user;
            this.load_user_role(user, label).await
        })
    }
}
