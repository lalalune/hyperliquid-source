//! Compile-only roots for the IP configuration route. No entry calls a
//! store operation and no path is supplied by the comparison.
use net_utils::rate_config::{MultiplierStore, TrackedMultiplier};
use net_utils::rate_limiter::{ExcessObserver, RateBuckets};
use node115_base::time::{NaiveDateTime, utc_now};
use std::{fmt, fs, hint::black_box, net::IpAddr, path::Path};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(serde::Serialize, serde::Deserialize)]
struct Config {
    bucket_limit_mult_threshold: u64,
}

struct Json;

impl MultiplierStore for Json {
    type Error = anyhow::Error;
    fn now(&self) -> NaiveDateTime {
        utc_now()
    }
    #[inline(never)]
    fn is_file(&self, path: &str) -> bool {
        Path::new(path).is_file()
    }
    #[inline(never)]
    fn modified(&self, path: &str) -> anyhow::Result<NaiveDateTime> {
        let timestamp = fs::metadata(path)?.modified()?;
        Ok(chrono::DateTime::<chrono::Utc>::from(timestamp).naive_utc())
    }
    #[inline(never)]
    fn load(&self, path: &str) -> anyhow::Result<u64> {
        let config: Config = serde_json::from_str(&fs::read_to_string(path)?)?;
        Ok(config.bucket_limit_mult_threshold)
    }
    #[inline(never)]
    fn write_default(&self, path: &str, value: u64) -> anyhow::Result<()> {
        let config = Config {
            bucket_limit_mult_threshold: value,
        };
        fs::write(path, serde_json::to_vec_pretty(&config)?)?;
        Ok(())
    }
    #[inline(never)]
    fn report(&self, message: fmt::Arguments<'_>) {
        black_box((message, std::panic::Location::caller()));
    }
}

// Only the first ownership word and total size are inferred at 0x59db661
// and 0x4784548. The event sink is deliberately local to this projection.
#[repr(C)]
struct Output {
    events: Vec<(NaiveDateTime, IpAddr)>,
    unresolved: [u8; 152],
}

impl ExcessObserver<IpAddr> for Output {
    #[inline(never)]
    fn exceeded(&mut self, start: NaiveDateTime, key: IpAddr) {
        self.events.push((start, key));
    }
}

type Source = TrackedMultiplier<Json>;
type Window = RateBuckets<IpAddr, Source, Output>;

const _: () = {
    assert!(std::mem::size_of::<Option<Source>>() == 80);
    assert!(std::mem::size_of::<Window>() == 512);
};

fn main() {
    black_box(Source::open as *const ());
    black_box(Source::reload_if_changed as *const ());
    black_box(Window::reset as *const ());
    black_box(Window::exceeds as *const ());
}
