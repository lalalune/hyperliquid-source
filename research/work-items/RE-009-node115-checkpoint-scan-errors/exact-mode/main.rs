use node115_checkpoint_discovery::{Candidate as CheckpointCandidate, scan_message};
use std::{hint::black_box, path::PathBuf, sync::LazyLock};

#[path = "../../../../src/node115-db/src/owned_db_home/build_mode.rs"]
mod build_mode;
#[path = "../../../../src/node115-db/src/db_home/exact.rs"]
mod exact;
static BUILD_MODE: LazyLock<String> = LazyLock::new(|| build_mode::build_mode(std::env::args()));

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn scan(home: &PathBuf) -> anyhow::Result<Vec<CheckpointCandidate>> {
    scan_message(&home.join("checkpoint")).map_err(anyhow::Error::msg)
}

fn main() {
    let home = PathBuf::from(".");
    let lookup = |height| {
        exact::select(
            || scan(&home),
            height,
            || {
                let _ = &*BUILD_MODE;
            },
        )
    };
    assert!(lookup(black_box(7)).is_none());
    use std::fs;
    fs::create_dir("checkpoint").unwrap();
    assert!(lookup(7).is_none());
    for n in [
        "0",
        "7",
        "007",
        "18446744073709551615",
        "18446744073709551616",
    ] {
        fs::create_dir(home.join("checkpoint").join(n)).unwrap();
    }
    assert!(lookup(7).is_none());
    fs::write("checkpoint/007/CHECKPOINT_COMPLETE", []).unwrap();
    assert!(lookup(7).is_none());
    fs::write("checkpoint/7/CHECKPOINT_COMPLETE_EVMSTATE", []).unwrap();
    fs::write("checkpoint/0/CHECKPOINT_COMPLETE", []).unwrap();
    fs::write("checkpoint/18446744073709551615/CHECKPOINT_COMPLETE", []).unwrap();
    for n in [0, 7, u64::MAX] {
        let row = lookup(n).unwrap();
        assert_eq!(row.height, n);
        assert_eq!(row.path, home.join("checkpoint").join(n.to_string()));
    }
    assert!(lookup(8).is_none());
    println!("missing, empty, rejected, alias only, zero, EVM, max, miss passed");
}
