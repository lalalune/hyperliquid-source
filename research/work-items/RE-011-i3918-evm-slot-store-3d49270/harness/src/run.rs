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
    let text = unsafe { (*std::mem::transmute_copy::<WriteBatch, *mut String>(&b)).clone() };
    say(format!("write {db} [{text}]"));
    drop(b);
    if db == 8 { Err(rocks::Error { message: "failed".into() }) } else { Ok(()) }
}
#[no_mangle]
fn ext_now() -> Time {
    Time([4, 5, 6])
}

#[no_mangle]
fn load_slot(_: &Db, k: &SlotKey) -> Progress {
    say("load".into());
    match k.address[1] {
        0 => Empty,
        1 => Fixed(7),
        2 => Counting(7),
        _ => Counting(u64::MAX),
    }
}
#[no_mangle]
fn record_slot(r: &Vec<u8>, at: Time, row: Note<'_, SlotKey, SlotVal>) {
    say(format!("record {} {:?} {} {}", hex(r), at.0, hex(&row.k.to_bytes()), row.value.0[0]));
}
#[no_mangle]
fn ser_slot(v: &SlotVal, s: &mut rmp::Serializer) -> Result<(), rmp::Error> {
    if v.0[0] == 0 {
        s.wr.push(0xff);
        return Err(rmp::Error::Syntax("bad".into()));
    }
    s.wr.extend([v.0[0] as u8, s.named as u8]);
    Ok(())
}

fn table(mode: u8, tracking: Tracking<SlotKey>, records: Records, raw: usize) -> Table<SlotKey> {
    let owner = Box::leak(Box::new(Owner { a: [0; 8], raw }));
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
fn case(name: &str, key: SlotKey, value: Option<&SlotVal>, mode: u8, track: u8, rec: u8, raw: usize) {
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
    let mut t = table(mode, tracking, records, raw);
    for _ in 0..2 {
        t.store(Row { k: key, value });
    }
    let state = match &t.tracking {
        Tracking::On(m) => {
            m.iter().map(|(k, p)| format!("{}:{}", hex(&k.to_bytes()), progress(p))).collect::<String>()
        }
        _ => "-".into(),
    };
    println!("{name}: {} | {state}", LOG.take().join("; "));
}

pub fn run() {
    for mode in 0..29 {
        for track in 0..3 {
            for start in 0..4u8 {
                for value in 0..3u64 {
                    let rec = (mode + start) % 3;
                    let raw = 8 + usize::from(mode % 2 == 0);
                    let name = format!("slot {mode} {track} {start} {value}");
                    let mut address = [9u8; 20];
                    address[1] = start;
                    // Distinct limbs so big-endian encoding of slot[3], slot[2], slot[1], slot[0] is exercised.
                    let slot = [
                        0x0102_0304_0506_0700 | u64::from(start),
                        0x1112_1314_1516_1718,
                        0x2122_2324_2526_2728,
                        0x3132_3334_3536_3738,
                    ];
                    let key = SlotKey { address, slot };
                    let v = SlotVal([value * 5 - value.min(1) * 5; 4]);
                    case(&name, key, (value > 0).then_some(&v), mode, track, rec, raw);
                }
            }
        }
    }
}
