// MIT. Link the unmodified compiler object to boundary witnesses only.
include!("layout.rs");
use std::cell::Cell;

unsafe extern "Rust" {
    fn contains_user(map: &Index, key: &User) -> bool;
}

thread_local! {
    static CALL: Cell<Option<(u64, u64, usize)>> = const { Cell::new(None) };
    static PROBES: Cell<usize> = const { Cell::new(0) };
}

const TOKEN: u64 = 0xeab4_abcd_0000_0007;

#[unsafe(no_mangle)]
fn address_hash(a: u64, b: u64, key: &User) -> u64 {
    assert!(CALL.replace(Some((a, b, key.as_ptr().addr()))).is_none());
    TOKEN
}

// The fixture stores the query address and recorded probe result in two
// opaque header words. Check against a linear scan independent of the table.
#[unsafe(no_mangle)]
unsafe fn get_index_of(map: &Index, hash: u64, key: &User) -> Option<usize> {
    assert!(map.len >= 2);
    assert_eq!(
        CALL.take(),
        Some((map.seeds[0], map.seeds[1], map.table[0]))
    );
    assert_eq!((key.as_ptr().addr(), hash), (map.table[0], TOKEN));
    let rows = unsafe { std::slice::from_raw_parts(map.rows, map.len) };
    let hit = rows.iter().position(|row| &row.key == key);
    assert_eq!(hit.unwrap_or(usize::MAX), map.table[1]);
    PROBES.set(PROBES.get() + 1);
    hit
}

fn check(keys: &[User], key: &User, seeds: [u64; 2], index: usize, want: bool) {
    let rows: Vec<_> = keys
        .iter()
        .map(|&key| Entry {
            prefix: [u64::MAX; 9],
            key,
            tail: [0x55; 4],
        })
        .collect();
    let map = Index {
        reserved: rows.capacity(),
        rows: rows.as_ptr(),
        len: rows.len(),
        table: [key.as_ptr().addr(), index, 0, 0],
        seeds,
    };
    assert_eq!(unsafe { contains_user(&map, key) }, want);
    assert_eq!(CALL.take(), None);
    assert_eq!(PROBES.take(), usize::from(rows.len() >= 2));
}

fn user(s: &str) -> User {
    assert_eq!(s.len(), 40);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn main() {
    let key = [0x5a; 20];
    check(&[], &key, [1, 2], 0, false);
    check(&[key], &key, [1, 2], 0, true);
    for bit in 0..160 {
        let mut other = key;
        other[bit / 8] ^= 1 << (bit % 8);
        check(&[key], &other, [1, 2], 0, false);
    }
    let mut counts = [0, 0];
    for line in std::io::stdin().lines().skip(1) {
        let line = line.unwrap();
        let f: Vec<_> = line.split('\t').collect();
        let seeds = [1, 2].map(|i| u64::from_str_radix(f[i], 16).unwrap());
        let keys: Vec<_> = f[6].split(',').map(user).collect();
        let index = if f[9] == "none" {
            usize::MAX
        } else {
            f[9].parse().unwrap()
        };
        let want: bool = f[8].parse().unwrap();
        check(&keys, &user(f[7]), seeds, index, want);
        counts[want as usize] += 1;
    }
    assert_eq!(counts, [76, 304]);
    println!("PASS empty=1 singleton=161 recorded_multi=380 (304 hit, 76 miss)");
}
