#![forbid(unsafe_code)]
//! Offline construction projection of the 0xb0-byte daily and hourly writer.

use chrono::{DateTime, NaiveDate, NaiveDateTime, Timelike, Utc};
use dir_lifetime::singleton::Singleton;
use global_constants::STATIC_CONFIG;
use std::fs::File;
use std::io::BufWriter;
use std::sync::LazyLock;
use std::time::SystemTime;

static FLUSH_PERIOD: LazyLock<f64> = LazyLock::new(|| {
    let interval: f64 = std::env::var("LINER_FLUSH_PERIOD").map_or(60.0, |s| s.parse().unwrap());
    assert!(interval.is_finite() && interval >= 0.0);
    interval
});

pub struct Liner {
    pub path: String,
    pub buffer: Option<BufWriter<File>>,
    pub interval: f64,
    pub last_flush: Option<NaiveDateTime>,
}

impl Liner {
    fn new(path: String) -> Self {
        Self {
            path,
            buffer: None,
            interval: *FLUSH_PERIOD,
            last_flush: None,
        }
    }
}

pub struct Writer {
    pub root: String,
    pub registration: Singleton,
    pub liner: Liner,
    pub date: NaiveDate,
    pub opened: NaiveDateTime,
    pub hour: Option<u8>,
    pub flush: bool,
}

fn now() -> NaiveDateTime {
    DateTime::<Utc>::from(SystemTime::now()).naive_utc()
}

impl Writer {
    #[inline(never)]
    pub fn daily(name: &str) -> Self {
        let date = now().date();
        assert!(!name.starts_with('/') && !name.ends_with('/'));
        let root = format!("{}/data/{name}", STATIC_CONFIG.cham_dir);
        let registration = Singleton::new("daily_liner", &root);
        let liner = Liner::new(format!("{root}/{}", date.format("%Y%m%d")));
        Self {
            root,
            registration,
            liner,
            date,
            opened: now(),
            hour: None,
            flush: false,
        }
    }

    #[inline(never)]
    pub fn hourly(mut self) -> Self {
        let clock = now();
        self.date = clock.date();
        let hour = clock.hour() as u8;
        self.hour = Some(hour);
        self.liner = Liner::new(format!(
            "{}/hourly/{}/{hour}",
            self.root,
            self.date.format("%Y%m%d")
        ));
        self
    }
}

use node115_db::rocks_db::{PersistentShardKvStore, RocksDbShard};
use std::{collections::BTreeMap, sync::Arc};

pub struct Hub {
    pub home: String,
    pub handles: BTreeMap<RocksDbShard, Arc<PersistentShardKvStore>>,
}

impl Hub {
    #[inline(never)]
    pub fn fixture(dir: &str) -> Self {
        Self {
            home: dir.to_owned(),
            handles: [
                RocksDbShard::Exchange,
                RocksDbShard::Rpc,
                RocksDbShard::EvmState,
            ]
            .into_iter()
            .map(|s| {
                (
                    s,
                    Arc::new(PersistentShardKvStore::open(dir.as_ref(), s).unwrap()),
                )
            })
            .collect(),
        }
    }
}
