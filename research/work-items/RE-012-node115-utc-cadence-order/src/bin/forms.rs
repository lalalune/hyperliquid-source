//! Source controls for the UTC gate. Each differs from `Cadence::tick` in one respect.
use chrono::NaiveDateTime;
use node115_base::{bucket_guard::observer::deadline, time::Sample};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Gate<T> {
    interval: f64,
    last: Option<T>,
}

#[inline(always)]
fn passed(now: Sample, interval: f64, previous: Sample) -> bool {
    previous + interval < now
}

macro_rules! gate {
    ($name:ident, $t:ty, $s:ident, $now:ident, $due:expr) => {
        #[inline(never)]
        pub fn $name($s: &mut Gate<$t>, $now: $t) -> bool {
            let due = $due;
            if due {
                $s.last = Some($now);
            }
            due
        }
    };
}

gate!(
    same,
    Sample,
    s,
    now,
    match s.last {
        None => true,
        Some(_) => passed(now, s.interval, s.last.unwrap()),
    }
);
// The previous sample is read before the current one.
gate!(
    payload_first,
    Sample,
    s,
    now,
    s.last.is_none_or(|l| passed(now, s.interval, l))
);
gate!(
    interval_last,
    Sample,
    s,
    now,
    match s.last {
        None => true,
        Some(_) => {
            let n = now;
            s.last.unwrap() + s.interval < n
        }
    }
);
gate!(
    compared_first,
    Sample,
    s,
    now,
    match s.last {
        None => true,
        Some(_) => {
            let (n, i) = (now, s.interval);
            n > s.last.unwrap() + i
        }
    }
);
gate!(
    borrowed,
    Sample,
    s,
    now,
    match &s.last {
        None => true,
        Some(l) => passed(now, s.interval, *l),
    }
);
// The unwrapped Chrono type with the same arithmetic.
gate!(
    plain,
    NaiveDateTime,
    s,
    now,
    match s.last {
        None => true,
        Some(_) => {
            let (n, i) = (now, s.interval);
            deadline(&s.last.unwrap(), i) < n
        }
    }
);

fn main() {
    for f in [
        same as *const (),
        payload_first as _,
        interval_last as _,
        compared_first as _,
        borrowed as _,
        plain as _,
    ] {
        std::hint::black_box(f);
    }
}
