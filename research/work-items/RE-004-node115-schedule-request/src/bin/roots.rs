//! Entry points kept alive for the offline comparison. The program is not run.
use schedule_request::{remove, report_overflow, request_compact, request_extended};

fn main() {
    for f in [request_compact as *const (), request_extended as _, remove as _, report_overflow as _] {
        std::hint::black_box(f);
    }
}
