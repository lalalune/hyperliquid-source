//! Field offsets of the watcher layouts under rustc 1.95.0 + chrono 0.4.38 (prints one line per candidate).
use std::mem::offset_of;

use chrono::{DateTime, FixedOffset, NaiveDateTime};

pub struct Cfg7 { pub ips: Vec<u32>, pub a: u64, pub b: u64, pub c: u64, pub d: u64 }
pub struct Cfg4 { pub ips: Vec<u32>, pub a: u64 }

macro_rules! watcher {
    ($name:ident, $t:ty, $o:ty) => {
        pub struct $name { pub path: String, pub value: $t, pub interval_secs: f64, pub last_check: $o, pub reloads: u64, pub mtime: NaiveDateTime }
        println!("{} value={} interval={} last_check={} reloads={} mtime={} size={}", stringify!($name), offset_of!($name, value), offset_of!($name, interval_secs), offset_of!($name, last_check), offset_of!($name, reloads), offset_of!($name, mtime), std::mem::size_of::<$name>());
    };
}

fn main() {
    watcher!(Fixed7, Cfg7, Option<DateTime<FixedOffset>>);
    watcher!(Fixed4, Cfg4, Option<DateTime<FixedOffset>>);
    watcher!(Naive7, Cfg7, Option<NaiveDateTime>);
    watcher!(Naive4, Cfg4, Option<NaiveDateTime>);
    watcher!(U64x7, Cfg7, Option<u64>);
}
