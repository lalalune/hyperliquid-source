use node115_bootstrap_range::replay::{dispatch, worker_return, Cleanup, Dispatch, WorkerReturn};
use std::io::{self, Write};

fn action(cleanup: Cleanup) -> u8 {
    match cleanup {
        Cleanup::None => 0,
        Cleanup::ReleasePair => 1,
        Cleanup::Nested => 2,
    }
}

fn main() {
    let mut rows = Vec::new();
    for tag in 0..=255 {
        for owner in [0, 1, 1 << 32, u64::MAX] {
            rows.extend(match dispatch(tag, owner) {
                Dispatch::CallWorker => [1, 0, 0],
                Dispatch::ClearFlags => [2, 0, 0],
                Dispatch::ForwardTag(t) => [3, 0, t],
            });
        }
        for state in 0..=255 {
            rows.extend(match worker_return(tag, state) {
                WorkerReturn::Pending => [4, 0, 0],
                WorkerReturn::ClearFlags(c) => [2, action(c), 0],
                WorkerReturn::ForwardTag(c, t) => [3, action(c), t],
            });
        }
    }
    io::stdout().write_all(&rows).unwrap();
}
