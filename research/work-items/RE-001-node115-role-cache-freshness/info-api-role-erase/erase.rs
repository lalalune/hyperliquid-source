// Offline role context cleanup. Payload bytes unrelated to equality are opaque.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Key<'a> {
    path: &'a [u8],
    line: u32,
    id: u64,
}

#[repr(C)]
struct Pair<'a> {
    first: Key<'a>,
    second: Key<'a>,
    payload: [u8; 48],
}

impl Pair<'_> {
    fn involves(&self, key: Key<'_>) -> bool {
        self.first == key || self.second == key
    }
}

const EMPTY: u8 = 255;
const DELETED: u8 = 128;

#[derive(Clone)]
struct Table {
    ctrl: Vec<u8>,
    growth: usize,
    items: usize,
}

impl Table {
    // Fixture tables have at least one whole group and a mirrored tail.
    fn erase(&mut self, at: usize) {
        let n = self.ctrl.len() - 16;
        assert!(at < n && self.ctrl[at] < 128);
        let left = (1..=16)
            .take_while(|&j| self.ctrl[(at + n - j) % n] != EMPTY)
            .count();
        let right = (0..16)
            .take_while(|&j| self.ctrl[(at + j) % n] != EMPTY)
            .count();
        let marker = if left + right >= 16 {
            DELETED
        } else {
            self.growth += 1;
            EMPTY
        };
        self.items -= 1;
        self.ctrl[at] = marker;
        if at < 16 {
            self.ctrl[n + at] = marker;
        }
    }

    fn remove_pairs(&mut self, pairs: &[Pair<'_>], key: Key<'_>) {
        assert_eq!(self.ctrl.len(), pairs.len() + 16);
        for (i, pair) in pairs.iter().enumerate() {
            if self.ctrl[i] < 128 && pair.involves(key) {
                self.erase(i);
            }
        }
    }
}

// The primary lookup has already produced either a matching slot or a miss.
fn cleanup(
    owner: &mut Table,
    hit: Option<(usize, u64)>,
    pairs: &mut Table,
    rows: &[Pair<'_>],
    key: Key<'_>,
) -> Option<u64> {
    let release = hit.and_then(|(index, capacity)| {
        owner.erase(index);
        match capacity {
            0 | 0x8000_0000_0000_0000 => None,
            n => Some(n),
        }
    });
    pairs.remove_pairs(rows, key);
    release
}

fn main() {
    let path = b"info_server/src/abci_state_info_handler.rs";
    let other = path.to_vec();
    let key = Key {
        path,
        line: 822,
        id: 7,
    };
    let inputs = [
        Key {
            path: &other,
            ..key
        },
        Key { line: 823, ..key },
        Key {
            id: 7 + (1 << 32),
            ..key
        },
        Key {
            path: &path[..41],
            ..key
        },
        Key {
            path: b"Info_server/src/abci_state_info_handler.rs",
            ..key
        },
    ];
    assert_eq!(std::mem::size_of::<Pair>(), 112);
    assert_eq!(std::mem::offset_of!(Pair, second), 32);
    assert_ne!(other.as_ptr(), path.as_ptr());
    let mut pairs = Vec::new();
    for first in inputs {
        for second in inputs {
            pairs.push(Pair {
                first,
                second,
                payload: [0; 48],
            });
        }
    }
    pairs.resize_with(64, || Pair {
        first: key,
        second: key,
        payload: [0; 48],
    });
    let mut ctrl = vec![EMPTY; 80];
    ctrl[..25].fill(71);
    ctrl[28] = DELETED;
    ctrl[39] = 37;
    ctrl.copy_within(..16, 64);
    let original = Table {
        ctrl,
        growth: 29,
        items: 26,
    };
    for hit in [None, Some((23, 0)), Some((23, 28)), Some((23, 1 << 63))] {
        let mut t = original.clone();
        let mut owner = Table {
            ctrl: vec![EMPTY; 80],
            growth: 55,
            items: 1,
        };
        owner.ctrl[23] = 71;
        let released = cleanup(&mut owner, hit, &mut t, &pairs, key);
        println!(
            "primary {} {} {} {released:?}",
            owner.items, owner.growth, owner.ctrl[23]
        );
        println!("pairs {} {} {:02x?}", t.items, t.growth, t.ctrl);
    }
    for i in [0, 15, 16, 63] {
        for left in 0..=16 {
            for right in 1..=16 {
                let mut ctrl = vec![EMPTY; 80];
                for j in 64 + i - left..64 + i + right {
                    ctrl[j % 64] = if j == 64 + i { 71 } else { DELETED };
                }
                ctrl.copy_within(..16, 64);
                let mut table = Table {
                    ctrl,
                    items: 1,
                    growth: 56 - left - right,
                };
                table.erase(i);
                assert_eq!(table.ctrl[..16], table.ctrl[64..]);
                println!(
                    "{i} {left} {right} {} {} {}",
                    table.ctrl[i], table.items, table.growth
                );
            }
        }
    }
}
