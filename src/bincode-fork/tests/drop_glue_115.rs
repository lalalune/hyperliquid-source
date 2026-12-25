//! Drop of key-value rows, pages and shared attachment lists against the eight #115 functions that the codecs call only
//! while unwinding.
//!
//! Rows come from research/work-items/RE-005-i3907-drop-glue-emulation/verify.py: a value built by the target's decoder
//! and the frees that the drop function makes on it. The same value is built here from std types with the target's
//! layout, and the frees are compared in order. `block` rows are not compared: the target keeps votes in ring and tree
//! maps, `BlockWire` in vectors.

use bincode_fork::de::ReplayWire;
use bincode_fork::{Decode, DecoderImpl, SliceReader, standard};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::Arc;

struct Recording;

thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
    static FREED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

// SAFETY: every call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for Recording {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ON.try_with(|on| on.replace(false)).unwrap_or(false) {
            FREED.with(|freed| freed.borrow_mut().push(layout.size()));
            ON.with(|on| on.set(true));
        }
        // SAFETY: as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Recording = Recording;

const ROWS: &str = include_str!("../../../research/work-items/RE-005-i3907-drop-glue-emulation/vectors.tsv");
const COUNTS: &str = r#"{"block": 58, "list": 26, "page": 8, "pair": 21}"#;

type Pair = (Box<[u8]>, Box<[u8]>);
type Attachments = Vec<([u8; 32], Arc<Vec<u8>>)>;

fn freed<T>(value: T) -> Vec<usize> {
    FREED.with(|freed| freed.borrow_mut().clear());
    ON.with(|on| on.set(true));
    drop(value);
    ON.with(|on| on.set(false));
    FREED.with(|freed| freed.borrow().clone())
}

/// `3*f1 f5` as the sizes 1, 1, 1, 5.
fn sizes(text: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for word in text.split(' ').filter(|w| *w != "-") {
        let (n, size) = word.split_once('*').unwrap_or(("1", word));
        out.resize(out.len() + n.parse::<usize>().unwrap(), size.strip_prefix('f').unwrap().parse().unwrap());
    }
    out
}

#[test]
fn drops_free_the_same_buffers_in_the_same_order_as_node115() {
    assert_eq!(size_of::<Pair>(), 32);
    assert_eq!(size_of::<([u8; 32], Arc<Vec<u8>>)>(), 40);
    let mut last = Vec::new();
    let mut counts = BTreeMap::<String, usize>::new();
    for line in ROWS.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 8, "{line}");
        let input: Vec<u8> = match f[2].strip_prefix('^') {
            Some(n) => last[..n.parse().unwrap()].to_vec(),
            None => {
                last = (0..f[2].len()).step_by(2).map(|i| u8::from_str_radix(&f[2][i..i + 2], 16).unwrap()).collect();
                last.clone()
            }
        };
        let mut kind = f[1].split(':');
        let what = kind.next().unwrap();
        *counts.entry(what.into()).or_default() += 1;
        let page = || -> Option<Vec<Pair>> {
            let mut d = DecoderImpl::new(SliceReader::new(&input[1..]), standard());
            (input[0] == 0).then(|| Vec::decode(&mut d).unwrap())
        };
        let got = match what {
            "pair" => page().unwrap().into_iter().flat_map(freed).collect(),
            "page" => freed(page()),
            "list" => {
                let mut d = DecoderImpl::new(SliceReader::new(&input), standard());
                let ReplayWire::Block { attachments: Some(rows), .. } = ReplayWire::decode(&mut d).unwrap() else {
                    panic!("{line}")
                };
                let list: Attachments = rows.iter().map(|row| (row.id, Arc::new(row.bytes.to_vec().into()))).collect();
                let held: Vec<_> = list.iter().take(kind.nth(1).unwrap().parse().unwrap()).map(|row| row.1.clone()).collect();
                let got = freed(list);
                assert!(held.iter().all(|arc| Arc::strong_count(arc) == 1));
                got
            }
            _ => continue,
        };
        assert_eq!(got, sizes(f[7]), "{line}");
    }
    assert_eq!(format!("{counts:?}"), COUNTS);
}
