#![forbid(unsafe_code)]
extern crate self as node115_base;
#[path = "../../../src/node115-base/src/data_cache.rs"]
pub mod data_cache;

include!("../../../src/node-runtime/src/artifact/cache.rs");

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    use std::hint::black_box;
    let home = std::env::var("HOME").unwrap();
    exercise(&home);
    for (key, name) in [
        (&NODE_METADATA_CACHE, "node_metadata.json"),
        (&NODE_ARTIFACT_CACHE, "node_artifact_2.json"),
        (&CacheKey("abci_state"), "abci_state.rmp"),
        (&CacheKey("abci_state.rmp"), "abci_state.rmp.json"),
    ] {
        let path = cache_path(black_box(key));
        assert_eq!(path, format!("{home}/cham/hyperliquid_data/{name}"));
    }
    println!("Both node keys, state key and double extension matched under a synthetic HOME.");
}
// Stand in for the serialization call. Check both arguments before
// supplying a controlled outcome. No file is opened.
struct Probe {
    expected: String,
    line: u32,
    fail: bool,
    calls: std::cell::Cell<usize>,
}

#[inline(never)]
fn probe(
    data: &Probe,
    path: &str,
    site: &'static std::panic::Location<'static>,
) -> anyhow::Result<()> {
    data.calls.set(data.calls.get() + 1);
    assert_eq!(path, data.expected);
    assert_eq!(site.line(), data.line);
    assert_eq!(site.file(), file!());
    if data.fail {
        anyhow::bail!("synthetic cache failure")
    }
    Ok(())
}

#[track_caller]
fn save(key: &CacheKey<'_>, data: &Probe) {
    write_cache(key, |path, site| probe(data, path, site))
}

fn exercise(home: &str) {
    use std::hint::black_box;
    let mut data = Probe {
        expected: format!("{home}/cham/hyperliquid_data/node_artifact_2.json"),
        line: 0,
        fail: false,
        calls: std::cell::Cell::new(0),
    };
    data.line = line!() + 1;
    save(black_box(&NODE_ARTIFACT_CACHE), &data);
    assert_eq!(data.calls.get(), 1);
    data.fail = true;
    let previous = std::panic::take_hook();
    let line = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let hook = line.clone();
    std::panic::set_hook(Box::new(move |info| {
        hook.store(
            info.location().unwrap().line(),
            std::sync::atomic::Ordering::Relaxed,
        );
    }));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        data.line = line!() + 1;
        save(black_box(&NODE_ARTIFACT_CACHE), &data);
    }));
    std::panic::set_hook(previous);
    let error = result.unwrap_err();
    assert!(
        error
            .downcast_ref::<String>()
            .unwrap()
            .contains("synthetic cache failure")
    );
    assert_eq!(data.calls.get(), 2);
    assert_eq!(line.load(std::sync::atomic::Ordering::Relaxed), data.line);
    println!(
        "Success and failure each called the writer once. Both locations reached the callback and the error panicked at its caller."
    );
}
