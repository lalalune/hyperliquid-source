//! Model of the fixed-path loader for `node_config.json`.
use dep::{modified_time, source, Error, Source, Time};
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::sync::LazyLock;

/// Stand-in for the lazily read build arguments, forced after the file has been decoded.
pub static MODE: LazyLock<[u64; 2]> = LazyLock::new(|| black_box([0; 2]));

/// 56 bytes with one vector of 4-byte rows at the start.
pub struct Value {
    ips: Vec<Ipv4Addr>,
    rest: [u64; 4],
}

#[repr(C)]
pub struct Cadence {
    every: f64,
    last: Option<Time>,
}
impl Cadence {
    #[inline]
    fn new(every: f64) -> Option<Self> {
        if every > 0.0 {
            Some(Self { every, last: None })
        } else {
            None
        }
    }
}

pub struct Tracker<T> {
    path: String,
    value: T,
    checks: Cadence,
    error: Option<Error>,
    modified: Time,
}

/// Stand-in for the file reader 0x26a3270. Only its call boundary is compared.
#[inline(never)]
#[track_caller]
pub fn read(path: &str) -> Result<Value, Error> {
    black_box((path, std::panic::Location::caller()));
    if black_box(false) {
        panic!()
    }
    if black_box(false) {
        Err(Box::new(1))
    } else {
        Ok(Value {
            ips: Vec::new(),
            rest: black_box([0; 4]),
        })
    }
}

impl Tracker<Value> {
    #[track_caller]
    fn load(source: Source) -> Result<Self, Error> {
        let path = source.path;
        let modified = modified_time(&path)?;
        let value = read(&path)?;
        LazyLock::force(&MODE);
        Ok(Self {
            path,
            value,
            checks: Cadence::new(5.0).unwrap(),
            error: None,
            modified,
        })
    }
}

#[inline(never)]
#[track_caller]
pub fn node_config() -> Result<Tracker<Value>, Error> {
    Tracker::load(source())
}
