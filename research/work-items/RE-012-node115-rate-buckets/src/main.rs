//! #115 reset projection. Reporting and reload internals are deliberately
//! outside these reset functions. The harness never executes either callback.
#[path = "../../../../src/net-utils/src/rate_limiter.rs"]
pub mod rate_limiter;

use node115_base::time::NaiveDateTime;
use rate_limiter::{LimitSource, RateBuckets};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::panic::Location;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key20([u8; 20]);

impl Hash for Key20 {
    fn hash<H: Hasher>(&self, hasher: &mut H) {
        hasher.write(&self.0);
    }
}

// 0x478453c..0x4784553 copies exactly 0xb0 bytes. Only the leading
// absence sentinel is tested at 0x59db661. No logging format inferred.
#[repr(C)]
struct Output {
    owner: Vec<u8>,
    unresolved: [u8; 152],
}

// Project the 0x50-byte source slot identified at 0x47844d4..0x4784510.
// A local callback at the last-error pointer position stands in for
// external refresh. Its body is excluded from comparison.
#[repr(C)]
struct Source {
    path: String,
    factor: u64,
    seconds: f64,
    checked: Option<NaiveDateTime>,
    update: fn(&mut Source, &'static Location<'static>),
    modified: NaiveDateTime,
}

impl LimitSource for Source {
    fn multiplier(&self) -> u64 {
        self.factor
    }

    #[inline(never)]
    fn refresh(&mut self) {
        (self.update)(self, Location::caller());
    }
}

type Window<K> = RateBuckets<K, Source, Output>;

const _: () = {
    assert!(std::mem::size_of::<Option<Source>>() == 0x50);
    assert!(std::mem::size_of::<Option<Output>>() == 0xb0);
    assert!(std::mem::size_of::<Window<IpAddr>>() == 0x200);
    assert!(std::mem::size_of::<Window<Key20>>() == 0x200);
};

fn main() {
    std::hint::black_box(Window::<IpAddr>::reset as *const ());
    std::hint::black_box(Window::<Key20>::reset as *const ());
    std::hint::black_box(Source::refresh as *const ());
}
