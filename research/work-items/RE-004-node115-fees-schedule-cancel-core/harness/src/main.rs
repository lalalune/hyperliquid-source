//! Entry points kept alive for the offline comparison. The program is not run.
#![forbid(unsafe_code)]
mod schedule;

fn main() {
    for f in [schedule::schedule_cancel as *const (), schedule::volumes as _, schedule::remove as _, schedule::report_overflow as _] {
        std::hint::black_box(f);
    }
}
