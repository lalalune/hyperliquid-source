//! Printing stand-ins for the external functions. Each batch holds one key and value in memory.
use super::*;
use std::cell::RefCell;

thread_local! { static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) }; }
fn say(s: String) {
    LOG.with(|l| l.borrow_mut().push(s));
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[no_mangle]
extern "C" fn rocksdb_writebatch_create() -> *mut u8 {
    Box::into_raw(Box::new(String::new())).cast()
}
#[no_mangle]
unsafe extern "C" fn rocksdb_writebatch_destroy(b: *mut u8) {
    drop(Box::from_raw(b.cast::<String>()));
    say("destroy".into());
}
#[no_mangle]
unsafe extern "C" fn rocksdb_writebatch_put(b: *mut u8, k: *const u8, n: usize, v: *const u8, m: usize) {
    let (k, v) = (std::slice::from_raw_parts(k, n), std::slice::from_raw_parts(v, m));
    *b.cast::<String>() = format!("{}={}", hex(k), hex(v));
}
#[no_mangle]
fn ext_write(db: usize, b: WriteBatch) -> Result<(), rocks::Error> {
    // `WriteBatch` is one pointer.
    let text = unsafe { (*std::mem::transmute_copy::<WriteBatch, *mut String>(&b)).clone() };
    say(format!("write {db} [{text}]"));
    drop(b);
    if db == 8 { Err(rocks::Error { message: "failed".into() }) } else { Ok(()) }
}
#[no_mangle]
fn ext_now() -> Time {
    Time([4, 5, 6])
}

fn loaded(k: &[u8]) -> Progress {
    say("load".into());
    match k[1] {
        0 => Empty,
        1 => Fixed(7),
        2 => Counting(7),
        _ => Counting(u64::MAX),
    }
}
fn ser(first: u64, s: &mut rmp::Serializer) -> Result<(), rmp::Error> {
    if first == 0 {
        s.wr.push(0xff);
        return Err(rmp::Error::Syntax("bad".into()));
    }
    s.wr.extend([first as u8, s.named as u8]);
    Ok(())
}
macro_rules! externs {
    ($k:ty, $v:ty, $load:ident, $record:ident, $ser:ident) => {
        #[no_mangle]
        fn $load(_: &Db, k: &$k) -> Progress {
            loaded(k)
        }
        #[no_mangle]
        fn $record(r: &Vec<u8>, at: Time, row: Note<'_, $k, $v>) {
            say(format!("record {} {:?} {} {}", hex(r), at.0, hex(&row.k), row.value.0[0]));
        }
        #[no_mangle]
        fn $ser(v: &$v, s: &mut rmp::Serializer) -> Result<(), rmp::Error> {
            ser(v.0[0], s)
        }
    };
}
externs!([u8; 20], Account, load_account, record_account, ser_account);
externs!([u8; 32], Code, load_code, record_code, ser_code);

fn table<K: Key>(mode: u8, tracking: Tracking<K>, records: Records, raw: usize) -> Table<K> {
    let owner = Box::leak(Box::new(Owner { a: [0; 8], raw }));
    // `Mode` is a `u8` enum with the values 0..=28.
    let mode = unsafe { std::mem::transmute::<u8, Mode>(mode) };
    Table { tracking, db: Db { prefix: vec![0xaa, 0xbb], owner, mode, records } }
}
fn progress(p: &Progress) -> String {
    match p {
        Empty => "empty".into(),
        Fixed(n) => format!("fixed {n}"),
        Counting(n) => format!("counting {n}"),
    }
}
/// Store twice under one key, so that the second store sees the progress of the first.
fn case<K: Key + AsRef<[u8]>>(name: &str, key: K, value: Option<&K::V>, mode: u8, track: u8, rec: u8, raw: usize) {
    let tracking = match track {
        0 => Tracking::Off,
        1 => Tracking::On(BTreeMap::new()),
        _ => Tracking::Other,
    };
    let records = match rec {
        0 => Records::Off,
        1 => Records::On(vec![0xcc]),
        _ => Records::Idle,
    };
    let mut t = table::<K>(mode, tracking, records, raw);
    for _ in 0..2 {
        t.store(Row { k: key, value });
    }
    let state = match &t.tracking {
        Tracking::On(m) => m.iter().map(|(k, p)| format!("{}:{}", hex(k.as_ref()), progress(p))).collect::<String>(),
        _ => "-".into(),
    };
    println!("{name}: {} | {state}", LOG.take().join("; "));
}

pub fn run() {
    for mode in 0..29 {
        for track in 0..3 {
            for start in 0..4 {
                for value in 0..3u64 {
                    let rec = (mode + start) % 3;
                    let raw = 8 + usize::from(mode % 2 == 0);
                    let name = format!("{mode} {track} {start} {value}");
                    let (mut a, mut c) = ([9; 20], [9; 32]);
                    (a[1], c[1]) = (start, start);
                    // Value 0 is a removed row, 1 fails to serialize and 2 is written.
                    let (va, vc) = (Account([value * 5 - value.min(1) * 5; 9]), Code([value * 5 - value.min(1) * 5; 4]));
                    case(&format!("account {name}"), a, (value > 0).then_some(&va), mode, track, rec, raw);
                    case(&format!("code {name}"), c, (value > 0).then_some(&vc), mode, track, rec, raw);
                }
            }
        }
    }
}
