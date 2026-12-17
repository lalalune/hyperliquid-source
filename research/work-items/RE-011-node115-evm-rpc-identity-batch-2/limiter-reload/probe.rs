use evm_rpc::limiter::LimiterSelector::{CallOrEstimateGas, FilterLogs};
use evm_rpc::permit_pools::{ConfigTracker, PermitPool, PermitPools, PoolConfig};
use node115_base::{runtime_utils::TrackedFile, time::from_unix_millis};
use std::{
    fs::File,
    sync::{Arc, LazyLock},
    time::{Duration, UNIX_EPOCH},
};

struct Pool(usize);
impl PermitPool for Pool {
    fn new(count: usize) -> Self {
        Self(count)
    }
}

struct Fixture {
    file: TrackedFile<[PoolConfig; 2]>,
    tick: u64,
}

fn config(count: usize, timeout: f64) -> [PoolConfig; 2] {
    [
        PoolConfig { count, timeout },
        PoolConfig {
            count: 3,
            timeout: timeout + 1.0,
        },
    ]
}

impl ConfigTracker for Fixture {
    fn root() -> &'static String {
        static ROOT: LazyLock<String> = LazyLock::new(|| ".".into());
        &ROOT
    }

    fn open((path, _): (String, bool)) -> Self {
        Self {
            file: TrackedFile::new(path, config(2, 1.0), 0.0).unwrap(),
            tick: 0,
        }
    }

    fn reload(&mut self) -> bool {
        self.tick += 1;
        let tick = self.tick;
        let now = from_unix_millis(1000 * tick).unwrap();
        let changed = self.file.reload_if_changed(
            &now,
            |_| match tick {
                2 => Err(std::io::Error::other("decode rejected").into()),
                4 => Ok(config(7, 5.0)),
                _ => panic!("unexpected decoder call at {tick}"),
            },
            |msg| println!("{msg}"),
        );
        let failed = self.file.last_error().is_some();
        println!("tick={tick} reload={changed} stored_error={failed}");
        assert_eq!((changed, failed), (tick == 4, matches!(tick, 2 | 3)));
        changed
    }

    fn config(&self) -> &[PoolConfig; 2] {
        self.file.value(|msg| println!("{msg}"))
    }
}

fn main() {
    let path = "file_mod_time_tracker/evm_rpc_config.json";
    std::fs::create_dir("file_mod_time_tracker").unwrap();
    let mut pools = PermitPools::<Fixture, Pool>::construct(|p| p);
    let (calls, first) = pools.select(CallOrEstimateGas);
    assert_eq!((calls.0, first), (2, 1.0));
    let stamp = |ms| {
        File::create(path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_millis(ms))
            .unwrap()
    };
    stamp(20100);
    let (stale, timeout) = pools.select(CallOrEstimateGas);
    assert!(Arc::ptr_eq(&calls, &stale));
    assert_eq!(timeout, first);
    std::fs::remove_file(path).unwrap();
    let (logs, old_timeout) = pools.select(FilterLogs);
    assert_eq!((logs.0, old_timeout), (3, 2.0));
    stamp(20100);
    let (same, new_timeout) = pools.select(FilterLogs);
    assert!(Arc::ptr_eq(&logs, &same));
    assert_eq!(new_timeout, 6.0);
    stamp(20999);
    let (new, timeout) = pools.select(CallOrEstimateGas);
    assert!(!Arc::ptr_eq(&calls, &new));
    assert_eq!((calls.0, new.0, timeout), (2, 7, 5.0));
    stamp(19999);
    assert!(Arc::ptr_eq(&new, &pools.select(CallOrEstimateGas).0));
    println!(
        "PASS same-stamp retry, both pools refreshed, equal-second and older versions skipped"
    );
}
