// Offline differential driver. Each line gives map mode, pool flag, clock,
// one proposed transaction and zero or more timestamped existing entries.
use std::io::{self, BufRead};
fn addr(last: u8) -> Address {
    let mut a = [0; 20];
    a[19] = last;
    a
}
fn fixture(args: &[u128]) -> Tx {
    let &[kind, id, nonce, fee, tip] = args else {
        panic!("transaction arity")
    };
    let mut bytes = [0; 32];
    bytes[16..].copy_from_slice(&id.to_be_bytes());
    macro_rules! body {
        ($p:expr,$t:expr,$q:expr,$r:expr) => {
            Body {
                prefix: [0; $p],
                fee,
                tip: [tip; $t],
                mid: [0; $q],
                nonce: nonce.try_into().unwrap(),
                suffix: [0; $r],
                id: OnceLock::from(bytes),
            }
        };
    }
    match kind {
        0 => Tx::Legacy(body!(6, 0, 4, 14)),
        1 => Tx::Access(body!(8, 0, 1, 17)),
        2 => Tx::Dynamic(body!(8, 1, 1, 17)),
        3 => Tx::Blob(body!(8, 1, 3, 19)),
        4 => Tx::Auth(body!(8, 1, 1, 19)),
        _ => panic!("variant"),
    }
}
fn instant(day: u32, ns: u32) -> Time {
    chrono::NaiveDate::from_ymd_opt(1970, 1, day)
        .unwrap()
        .and_hms_nano_opt(0, 1, 0, ns)
        .unwrap()
}
// Projection ends at the submit call or on the earlier error edge.
fn route(small: &Map, big: &Map, flag: Option<bool>, now: &Time, tx: &Tx) -> (usize, u16, u64) {
    let (pool, offset) = if flag.unwrap_or(false) {
        (big, 0x25f0)
    } else {
        (small, 0x2240)
    };
    let result = check(pool, now, &addr(3), tx);
    match result.tag {
        37 => (offset, 0, 0),
        // SAFETY: only error() emits tag 3 and always initializes code.
        3 => (offset, 0x160, unsafe { result.code.assume_init() }),
        _ => panic!("unexpected result tag"),
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u128> = line
            .unwrap()
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        let now = if v[2] == 1 { Time::MAX } else { instant(2, 1) };
        let tx = fixture(&v[3..8]);
        let mut items = Vec::new();
        for row in v[8..].chunks(6) {
            let then = match row[0] {
                9 => Time::MAX,
                3 => instant(2, 0),
                4 => instant(1, 0) - chrono::TimeDelta::seconds(1),
                5 => instant(1, 0) + chrono::TimeDelta::seconds(1),
                n => instant(1, n.try_into().unwrap()),
            };
            items.push(Item(then, fixture(&row[1..])));
        }
        let mode = v[0];
        let key = if mode % 2 == 0 { 3 } else { 4 };
        let pool = if mode < 2 {
            let mut rows = VecDeque::with_capacity(4);
            rows.push_back((addr(key), items));
            rows.push_back((addr(6), Vec::new()));
            rows.push_front((addr(1), Vec::new()));
            Map::Small(rows)
        } else {
            let keys: &[u8] = match mode {
                2 => &[1, 3, 6],
                3 => &[0, 1, 2],
                4 => &[0, 1, 2, 3, 4, 6, 7, 8, 9, 10, 11],
                5 => &[0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11],
                _ => panic!("bad map mode"),
            };
            let mut tree = std::collections::BTreeMap::new();
            for &k in keys {
                tree.insert(
                    addr(k),
                    if k == 3 {
                        std::mem::take(&mut items)
                    } else {
                        Vec::new()
                    },
                );
            }
            Map::Large(tree)
        };
        let empty = Map::new();
        let flag = match v[1] {
            0 => Some(false),
            1 => Some(true),
            2 => None,
            _ => panic!("bad flag"),
        };
        let (small, big) = if v[1] == 1 {
            (&empty, &pool)
        } else {
            (&pool, &empty)
        };
        let (offset, outer, code) = route(small, big, flag, &now, &tx);
        println!("{offset} {outer} {code}");
    }
}
