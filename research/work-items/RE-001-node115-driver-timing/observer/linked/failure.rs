#![allow(dead_code, improper_ctypes)]
use node115_base::{
    build_mode, cadence, latency_ema_projection, liner_date, registration, time, time_producer,
};
#[path = "../../../../../src/node115-base/src/daily_liner.rs"]
pub mod daily_liner;
#[path = "../../../../../src/node115-base/src/record_writer.rs"]
pub mod record_writer;
use chrono::{DateTime, NaiveDate, Utc};
use daily_liner::DailyLiner as Writer;
use std::collections::VecDeque;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Observer {
    secondary: Option<f64>,
    last: Option<(u64, u64)>,
    name: String,
    recent: VecDeque<f64>,
    samples: Vec<f64>,
    pending: [u64; 4],
    first: Option<Writer>,
    second: Option<Writer>,
    limit: usize,
    totals: [u64; 3],
    threshold: f64,
    period: f64,
    anchor: DateTime<Utc>,
    cap: usize,
    date: NaiveDate,
    day: DateTime<Utc>,
    window: DateTime<Utc>,
    scaled: bool,
    mode: bool,
}
const _: () = {
    assert!(size_of::<Observer>() == 608);
    assert!(std::mem::offset_of!(Observer, first) == 0x98);
    assert!(std::mem::offset_of!(Observer, second) == 0x148);
    assert!(std::mem::offset_of!(Observer, mode) == 0x25d);
};
unsafe extern "Rust" {
    fn factor() -> f64;
}
fn nonnegative(x: f64) -> f64 {
    use std::num::FpCategory::*;
    match x.classify() {
        Zero => x,
        Normal | Subnormal if x.is_sign_positive() => x,
        _ => 0.,
    }
}
#[unsafe(no_mangle)]
pub fn retain() {
    liner::observe_roots();
    std::hint::black_box(daily_liner::DailyLiner::rotation as *const ());
    std::hint::black_box(daily_liner::is_file as *const ());
    stream::retain_io();
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
}
mod stream {
    #[inline(never)]
    pub fn retain_io() {
        use std::{
            fs::File,
            hint::black_box,
            io::{BufWriter, Error, Write},
        };
        black_box(BufWriter::<File>::flush as fn(&mut BufWriter<File>) -> _);
        black_box(std::ptr::drop_in_place::<Error> as *const ());
        black_box(std::ptr::drop_in_place::<Option<BufWriter<File>>> as *const ());
    }
}

pub mod liner {
    // MIT. Liner from src/node115-base/src/liner.rs with the panic moved to release.
    use std::fs::{File, OpenOptions};
    use std::io::BufWriter;

    #[derive(Debug)]
    pub struct Liner {
        writer: Option<BufWriter<File>>,
        path: String,
    }

    impl Liner {
        #[must_use]
        pub fn new(path: String) -> Self {
            Self { path, writer: None }
        }

        pub fn writer(&mut self) -> &mut BufWriter<File> {
            let writer = &mut self.writer;
            let path = &self.path;
            writer.get_or_insert_with(|| {
                let file = OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(path.clone())
                    .unwrap_or_else(|error| super::release::open_failed(&path, error));
                BufWriter::with_capacity(16 * 1024, file)
            })
        }

        #[inline]
        pub(crate) fn flush(&mut self) {
            use std::io::Write;
            if let Err(error) = self.writer().flush() {
                drop(error);
            }
        }
    }

    impl Drop for Liner {
        #[inline]
        fn drop(&mut self) {
            self.flush();
        }
    }

    include!("../../../../../research/work-items/RE-001-node115-foundation-liner/diagnostics.rs");
    pub fn observe_roots() {
        roots();
        super::release::observe_roots();
    }
}

mod release {
    #[cold]
    #[inline(never)]
    pub fn open_failed(path: &&String, error: std::io::Error) -> ! {
        panic!("{}: {error}", *path)
    }

    use super::{Utc, VecDeque, factor, nonnegative};
    #[unsafe(no_mangle)]
    pub fn observe(mode: bool, name: &str, seconds: f64) -> Observer {
        let now = Utc::now();
        let first = None;
        let second = None;
        Observer {
            name: name.to_owned(),
            date: Utc::now().date_naive(),
            totals: [0; 3],
            limit: 2000,
            recent: VecDeque::new(),
            samples: Vec::new(),
            pending: [0; 4],
            first,
            second,
            threshold: nonnegative(seconds * unsafe { factor() }),
            mode,
            period: 30.,
            anchor: now,
            scaled: false,
            secondary: None,
            day: now,
            cap: 1000,
            window: now,
            last: None,
        }
    }

    use super::{Observer, record_writer};
    #[inline(never)]
    pub fn observe_roots() {
        std::hint::black_box(
            std::ptr::drop_in_place::<Option<std::io::BufWriter<std::fs::File>>> as *const (),
        );
        std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
        std::hint::black_box(
            std::io::BufWriter::<std::fs::File>::flush
                as fn(&mut std::io::BufWriter<std::fs::File>) -> _,
        );
        use std::io::Write;
        std::hint::black_box(std::ptr::drop_in_place::<Observer> as *const ());
        std::hint::black_box(std::ptr::drop_in_place::<record_writer::RecordWriter> as *const ());
    }
}
