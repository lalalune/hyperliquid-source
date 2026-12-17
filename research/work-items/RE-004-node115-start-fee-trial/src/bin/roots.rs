//! Entry points kept alive for the offline comparison. The program is not run.
use start_fee_trial::{remove, start_fee_trial};

fn main() {
    for f in [start_fee_trial as *const (), remove as _] {
        std::hint::black_box(f);
    }
}
