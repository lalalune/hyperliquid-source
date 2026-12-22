// MIT. Independent model of ownership at the InfoRequest field writer boundary.
// IDs stand for allocations. No native pointers or Rust enum layout assumptions.
use std::mem::{offset_of, replace, size_of};
const SIGN: u64 = 1 << 63;
#[repr(C)]
#[derive(Clone, Copy)]
struct Value([u64; 9]);
#[repr(C)]
struct Entry {
    key: [u64; 3],
    value: Value,
    hash: u64,
}
#[repr(C)]
struct Reply {
    index: u64,
    previous: Value,
}
enum Field {
    Text(String),
    Address(Option<[u8; 20]>),
    Flag(bool),
}
impl Field {
    fn pack(self) -> Value {
        let mut words = [0; 9];
        let s = match self {
            Field::Text(s) => Some(s),
            Field::Address(Some(bytes)) => Some(format!(
                "0x{}",
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            )),
            Field::Address(None) => {
                words[0] = SIGN;
                None
            }
            Field::Flag(b) => {
                words[0] = SIGN + 1;
                words[1] = b.into();
                None
            }
        };
        if let Some(s) = s {
            let len = s.len() as u64;
            words[..4].copy_from_slice(&[SIGN + 3, len, if len == 0 { 1 } else { 77 }, len]);
        }
        Value(words)
    }
}
fn contents(id: u64) -> &'static [u8] {
    match id {
        10 => b"coin",
        11 | 22 => b"user",
        _ => unreachable!(),
    }
}
fn insert(entries: &mut Vec<Entry>, incoming: Entry, frees: &mut Vec<u64>) -> Reply {
    for (index, row) in entries.iter_mut().enumerate() {
        if row.key[2] == incoming.key[2] && contents(row.key[1]) == contents(incoming.key[1]) {
            if incoming.key[0] != 0 {
                frees.push(incoming.key[1]);
            }
            return Reply {
                index: index as u64,
                previous: replace(&mut row.value, incoming.value),
            };
        }
    }
    entries.push(incoming);
    let mut none = Value([0; 9]);
    none.0[0] = SIGN + 5;
    Reply {
        index: (entries.len() - 1) as u64,
        previous: none,
    }
}
fn main() {
    println!(
        "layout {} {} {} {} {}",
        size_of::<Entry>(),
        offset_of!(Entry, value),
        offset_of!(Entry, hash),
        size_of::<Reply>(),
        offset_of!(Reply, previous)
    );
    for field in [
        Field::Text(String::new()),
        Field::Text("λ".into()),
        Field::Address(None),
        Field::Address(Some([0; 20])),
        Field::Flag(false),
        Field::Flag(true),
    ] {
        let v = field.pack();
        for old in [None, Some((0, 0)), Some((1, 1)), Some((3, 0)), Some((3, 8))] {
            let mut rows = vec![Entry {
                key: [4, 10, 4],
                value: Value([0; 9]),
                hash: 3,
            }];
            if let Some((tag, n)) = old {
                rows.push(Entry {
                    key: [9, 11, 4],
                    value: Value([SIGN + tag, n, 55, n, 4, 5, 6, 7, 8]),
                    hash: 8,
                });
            }
            let mut frees = vec![];
            let r = insert(
                &mut rows,
                Entry {
                    key: [4, 22, 4],
                    value: v,
                    hash: 8,
                },
                &mut frees,
            );
            let prev = r.previous.0;
            let drop_old = prev[0] != SIGN + 5;
            if drop_old && prev[0] == SIGN + 3 && prev[1] > 0 {
                frees.push(prev[2]);
            }
            let row = &rows[r.index as usize];
            println!(
                "{} {} {} {:?} {} {:?}",
                rows.len(),
                r.index,
                row.key[1],
                &row.value.0[..4],
                drop_old as u8,
                frees
            );
        }
    }
}
