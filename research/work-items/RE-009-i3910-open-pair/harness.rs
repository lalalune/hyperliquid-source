//! Test double at the RocksDB boundary. The store, BTreeMap::entry, progress,
//! key builder, and MessagePack encoding come from the probe and real crates.
use super::*;
use std::{
    cell::RefCell,
    fmt::Write,
    mem::{offset_of, size_of},
    path::PathBuf,
};

#[derive(Default)]
struct Trace {
    events: String,
    key: String,
    value: String,
    error: u8,
    capacity: Option<usize>,
    row: usize,
}

thread_local! {
    static TRACE: RefCell<Trace> = RefCell::new(Trace::default());
}

fn mark(c: char) {
    TRACE.with_borrow_mut(|t| t.events.push(c))
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes {
        write!(s, "{b:02x}").unwrap()
    }
    s
}

fn key() -> Key {
    std::array::from_fn(|i| (i * 71 + 98) as u8)
}

pub(super) fn emit<T>(_: &mut Writer, _: &DateTime<Utc>, row: &(Key, (), &T)) {
    TRACE.with_borrow(|t| {
        assert_eq!(row.0, key());
        assert_eq!(row.2 as *const T as usize, t.row)
    });
    mark('J')
}

// A bounded destination supplies a real rmp-serde I/O error. This checks what
// the store does with Err. The target runs separate allocator fault injections.
pub(super) fn fault<T: Serialize>(v: &T, named: bool) -> Option<rmp_serde::encode::Error> {
    mark(if named { 'M' } else { 'A' });
    if let Some(n) = TRACE.with_borrow(|t| t.capacity) {
        let mut out = vec![0; n];
        let mut buf = out.as_mut_slice();
        let err = if named {
            rmp_serde::encode::write_named(&mut buf, v)
        } else {
            rmp_serde::encode::write(&mut buf, v)
        }
        .unwrap_err();
        assert!(matches!(
            err,
            rmp_serde::encode::Error::InvalidValueWrite(_)
        ));
        Some(err)
    } else {
        None
    }
}

pub(super) mod rocksdb {
    use super::*;
    pub struct DB(pub Vec<Vec<u8>>);
    pub struct WriteBatch;
    pub struct Error(pub String);
    impl Error {
        pub fn into_string(self) -> String {
            self.0
        }
    }
    impl Default for WriteBatch {
        fn default() -> Self {
            mark('C');
            Self
        }
    }
    impl Drop for WriteBatch {
        fn drop(&mut self) {
            mark('D')
        }
    }
    impl WriteBatch {
        pub fn put(&mut self, k: impl AsRef<[u8]>, v: impl AsRef<[u8]>) {
            mark('P');
            TRACE.with_borrow_mut(|t| {
                t.key = hex(k.as_ref());
                t.value = hex(v.as_ref());
            })
        }
    }
    impl DB {
        pub fn write(&self, _batch: WriteBatch) -> Result<(), Error> {
            mark('W');
            match TRACE.with_borrow(|t| t.error) {
                0 => Ok(()),
                1 => Err(Error(String::new())),
                2 => Err(Error("synthetic".into())),
                _ => unreachable!(),
            }
        }
        pub fn raw_iterator(&self) -> Iter<'_> {
            Iter { db: self, i: 0 }
        }
    }
    pub struct Iter<'a> {
        db: &'a DB,
        i: usize,
    }
    impl Iter<'_> {
        pub fn seek(&mut self, k: impl AsRef<[u8]>) {
            mark('Q');
            self.i = self.db.0.partition_point(|row| row.as_slice() < k.as_ref())
        }
        pub fn valid(&self) -> bool {
            self.i < self.db.0.len()
        }
        pub fn key(&self) -> Option<&[u8]> {
            self.db.0.get(self.i).map(Vec::as_slice)
        }
        pub fn next(&mut self) {
            self.i += 1
        }
    }
}

const KINDS: [Mode; 29] = [
    Candle,
    FundingLedgerUpdates,
    NonFundingLedgerUpdates,
    BoleInterest,
    PortfolioSamples,
    UserFills,
    AssetTrades,
    LegacyRewardHistory,
    ExplorerUserTxs,
    FundingHistory,
    AssetCtxHistory,
    OrderHistory,
    UserTwapSliceFills,
    TwapHistory,
    UserPositionSamples,
    UserAggregatedFills,
    SpotEvents,
    GovProposals,
    DelegatorEvents,
    DelegatorRewardHistory,
    ValidatorBucketStats,
    EvmTxs,
    EvmBlockNumbers,
    EvmBlocks,
    SettledOutcomes,
    SettledQuestions,
    EvmStateAccounts,
    EvmStateContracts,
    EvmStateStorage,
];

fn build(prefix: Vec<u8>, kind: Mode, state: &str, writer: i64) -> Table {
    let k = key();
    let full = [prefix.as_slice(), k.as_slice()].concat();
    let mut rows = vec![];
    if matches!(state, "exact" | "suffix") {
        if state == "exact" {
            rows.push(full.clone());
        }
        rows.push([full.as_slice(), b"x"].concat());
        rows.push([full.as_slice(), b"y"].concat());
        let mut other = full.clone();
        *other.last_mut().unwrap() = 255;
        rows.push(other)
    }
    let mut pending = BTreeMap::new();
    match state {
        "empty" => {
            pending.insert(k, Progress::Empty);
        }
        "count" => {
            pending.insert(k, Progress::Counting(u64::MAX));
        }
        "fixed" => {
            pending.insert(k, Progress::Fixed(u64::MAX));
        }
        "before" | "after" => {
            pending.insert(
                [if state == "before" { 250 } else { 10 }; 32],
                Progress::Fixed(9),
            );
        }
        "left" | "right" => {
            let start = if state == "left" { 95 } else { 90 };
            for i in start..start + 11 {
                pending.insert(if i == k[0] { k } else { [i; 32] }, Progress::Fixed(9));
            }
        }
        "off" | "exact" | "suffix" | "vacant" => {}
        _ => panic!("unexpected state {state}"),
    }
    Table {
        tracking: u32::from(state != "off"),
        pending,
        record: Route {
            prefix,
            kind,
            db: Arc::new(rocksdb::DB(rows)),
        },
        writer: Writer {
            state: writer,
            rest: [0; 21],
        },
    }
}

fn apply<T: Serialize>(table: &mut Table, x: &T, present: bool) {
    TRACE.with_borrow_mut(|t| t.row = x as *const T as usize);
    store(table, present.then_some((key(), (), x)))
}

#[test]
fn layouts() {
    assert_eq!(size_of::<Option<(Key, (), &Lookup)>>(), 40);
    assert_eq!(size_of::<Option<(Key, (), &u64)>>(), 40);
    assert_eq!(size_of::<Progress>(), 16);
    assert_eq!(offset_of!(Table, pending), 8);
    assert_eq!(offset_of!(Table, record), 32);
    assert_eq!(offset_of!(Route, db), 24);
    assert_eq!(offset_of!(Route, kind), 32);
    assert_eq!(offset_of!(Table, writer), 72);
    assert_eq!(size_of::<Table>(), 248);
    assert_eq!(size_of::<Lookup>(), 16);
    assert_eq!(offset_of!(Lookup, index), 8);
}

#[test]
fn scenarios() {
    let dir = PathBuf::from(std::env::var_os("PROBE_DIR").expect("PROBE_DIR"));
    let data = std::fs::read_to_string(dir.join("cases.tsv")).unwrap();
    let mut results = String::new();
    for line in data.lines() {
        let fields: Vec<_> = line.split('\t').collect();
        let [address, mode, state, writer, present, a, b, prefix, fault, error]: [&str; 10] =
            fields.try_into().unwrap();
        let ns = (0..prefix.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&prefix[i..i + 2], 16).unwrap())
            .collect();
        let mut table = build(
            ns,
            KINDS[mode.parse::<usize>().unwrap()],
            state,
            writer.parse().unwrap(),
        );
        let block_number: u64 = a.parse().unwrap();
        let index: u64 = b.parse().unwrap();
        let capacity = match fault {
            "ok" => None,
            "first" => Some(0),
            "grow" => Some(8),
            _ => unreachable!(),
        };
        TRACE.replace(Trace {
            key: "-".into(),
            value: "-".into(),
            capacity,
            error: error.parse().unwrap(),
            ..Default::default()
        });
        match address {
            "0x57c49f0" => apply(&mut table, &block_number, present == "1"),
            "0x57c5120" => apply(
                &mut table,
                &Lookup {
                    block_number,
                    index,
                },
                present == "1",
            ),
            _ => unreachable!(),
        }
        let status = match table.pending.get(&key()) {
            None => "-".into(),
            Some(Progress::Empty) => "0".into(),
            Some(Progress::Fixed(n)) => format!("1:{n}"),
            Some(Progress::Counting(n)) => format!("2:{n}"),
        };
        TRACE.with_borrow(|t| {
            writeln!(results, "{}\t{}\t{}\t{}", t.events, t.key, t.value, status).unwrap()
        });
    }
    assert!(!results.is_empty());
    std::fs::write(dir.join("rust.tsv"), results).unwrap();
}
