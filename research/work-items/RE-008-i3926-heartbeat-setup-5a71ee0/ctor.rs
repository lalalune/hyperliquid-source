//! Object-only probe. No implementation of the external I/O operations is linked.
#![allow(dead_code)]
use base::l1_map::L1Map;
use chrono::{Duration, NaiveDateTime as Time, Utc};
use std::collections::BTreeSet;
use std::panic::Location;
use std::sync::LazyLock;
type Address = [u8; 20];
struct Writer(String, String, String, [u64; 13]);
#[repr(C)]
pub struct Context {
    path: String,
    threshold: f64,
    enabled: bool,
    interval: f64,
    last: Option<chrono::DateTime<chrono::FixedOffset>>,
    error: Option<anyhow::Error>,
    modified: Time,
}

struct Home(String, String, [u64; 4]);
pub struct Tracker {
    deadline: Time,
    a: L1Map<u64, (L1Map<u64, [u64; 3]>, [u64; 2])>,
    b: L1Map<Address, [u64; 3]>,
    c: L1Map<Address, [u64; 13]>,
    d: L1Map<[u64; 3], Writer>,
    writer: Writer,
    config: Context,
}
const _: () = assert!(
    std::mem::offset_of!(Tracker, deadline) == 0x188 && std::mem::offset_of!(Tracker, a) == 0x108
);
const _: () = assert!(std::mem::size_of::<Tracker>() == 408);
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Context>() == 88 && size_of::<Writer>() == 176);
    assert!(offset_of!(Context, threshold) == 24 && offset_of!(Context, enabled) == 32);
    assert!(offset_of!(Context, modified) == 72 && offset_of!(Context, error) == 64);
    assert!(offset_of!(Tracker, writer) == 0 && offset_of!(Tracker, config) == 176);
    assert!(
        offset_of!(Tracker, b) == 296
            && offset_of!(Tracker, c) == 328
            && offset_of!(Tracker, d) == 360
    );
};
// These interfaces model the call boundaries only. The home object and writer
// have provisional field types. No code here opens a file or starts a task.
unsafe extern "Rust" {
    static HOME: LazyLock<Home>;
    fn daily(label: &str) -> Writer;
    fn existing(path: String, caller: &'static Location<'static>) -> Context;
    fn persist(path: &str, threshold: f64, enabled: bool, caller: &'static Location<'static>);
    fn path_exists(path: &str) -> bool;
    fn populate(tracker: &mut Tracker, keys: &BTreeSet<Address>);
}
// Only the caller is compared. Model the missing-path defaults and leave
// the existing-path load and creation side effects outside this object.
#[inline(never)]
#[track_caller]
fn track((path, create): (String, bool)) -> Context {
    let caller = Location::caller();
    if unsafe { path_exists(&path) } {
        return unsafe { existing(path, caller) };
    }
    if create {
        unsafe { persist(&path, 0.15, true, caller) }
    }
    Context {
        path,
        threshold: 0.15,
        enabled: true,
        interval: 5.0,
        last: None,
        error: None,
        modified: chrono::DateTime::UNIX_EPOCH.naive_utc(),
    }
}
// Keep the caller location and boolean as live arguments.
#[unsafe(no_mangle)]
#[track_caller]
pub fn from_path(path: String, create: bool) -> Context {
    track((path, create))
}
#[unsafe(no_mangle)]
pub fn setup(keys: &BTreeSet<Address>) -> Tracker {
    const SUFFIX: &str = "";
    const CONFIG: &str = "heartbeat_jailing_config";
    fn make_path() -> String {
        unsafe { format!("{}{}/file_mod_time_tracker/{}.json", HOME.1, SUFFIX, CONFIG) }
    }
    let mut value = Tracker {
        deadline: Utc::now()
            .naive_utc()
            .checked_add_signed(Duration::seconds(180))
            .unwrap_or(Time::MAX),
        a: L1Map::new(),
        b: L1Map::new(),
        c: L1Map::new(),
        d: L1Map::new(),
        writer: unsafe { daily("validator_latency_ema") },
        config: track((make_path(), true)),
    };
    unsafe { populate(&mut value, keys) };
    value
}
