//! Slot 36 fixture probe. Only the no-clock, small direct writer path.
#![forbid(unsafe_code)]
use node115_abci::abci_hash::{
    ReductionNode::{self, Leaf, Nested},
    ReductionRow, blake3_hash, encode_reduction_node,
    signature_tracker::{NATIVE_MAP_TREE_TAG, ring_visit_indices},
};
use node115_abci::state::state_trackers::Trackers;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
};

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

// Reuse the checked tree walk with explicit slots. Stride 80 alone is ambiguous.
#[path = "../../../src/hl-node/src/checkpoint_root/ring_maps"]
mod checkpoint_root {
    use super::*;
    #[allow(dead_code)]
    mod trees;

    pub fn rows(input: &[u8]) -> Option<Vec<[u64; 10]>> {
        let (field, mut rest) = input.split_at_checked(32)?;
        let mut blocks = BTreeMap::new();
        while !rest.is_empty() {
            let (header, tail) = rest.split_at_checked(16)?;
            let (data, tail) = tail.split_at_checked(word(header, 8) as usize)?;
            if blocks.insert(word(header, 0), data).is_some() {
                return None;
            }
            rest = tail;
        }
        let (tag, id, head, n) = (
            word(field, 0),
            word(field, 8),
            word(field, 16),
            word(field, 24),
        );
        let mut rows = Vec::new();
        if n == 0 {
            return Some(rows);
        }
        if n > 16 {
            return None;
        }
        let mut seen = BTreeSet::new();
        let mut add = |key: &[u8], v: &[u8]| {
            let k = word(key, 0);
            if !seen.insert(k) || v[32..36] != [0; 4] {
                return None;
            }
            rows.push(std::array::from_fn(|i| {
                if i == 0 { k } else { word(v, (i - 1) * 8) }
            }));
            Some(())
        };
        if tag == NATIVE_MAP_TREE_TAG {
            trees::visit_slots(field, (0, 8, 0x60, 72, 0x37a, 0x380), 8, &blocks, add)?;
        } else {
            let data = blocks.get(&id)?.get(..(tag as usize).checked_mul(80)?)?;
            for i in ring_visit_indices(tag as usize, head, n)? {
                let (key, v) = data[i * 80..][..80].split_at(8);
                add(key, v)?;
            }
        }
        Some(rows)
    }
}

fn uint(b: &mut Vec<u8>, x: u64) {
    let (tag, width) = match x {
        0..=127 => {
            b.push(x as u8);
            return;
        }
        128..=255 => (0xcc, 1),
        256..=65535 => (0xcd, 2),
        65536..=0xffff_ffff => (0xce, 4),
        _ => (0xcf, 8),
    };
    b.push(tag);
    b.extend(&x.to_be_bytes()[8 - width..]);
}

fn field(rows: &[[u64; 10]], named: bool) -> Vec<u8> {
    let mut b = Vec::new();
    let key = |b: &mut Vec<u8>, name: &str| {
        if named {
            b.push(0xa0 | name.len() as u8);
            b.extend(name.as_bytes());
        }
    };
    let float = |b: &mut Vec<u8>, bits: u64| {
        b.push(0xcb);
        b.extend(bits.to_be_bytes());
    };
    key(&mut b, "reserve_accumulators");
    if rows.len() < 16 {
        b.push(0x90 + rows.len() as u8);
    } else {
        b.push(0xdc);
        b.extend((rows.len() as u16).to_be_bytes());
    }
    for r in rows {
        b.push(0x92);
        uint(&mut b, r[0]);
        b.push(if named { 0x84 } else { 0x94 });
        key(&mut b, "spot");
        uint(&mut b, r[7]);
        key(&mut b, "order_ntl");
        uint(&mut b, r[8]);
        key(&mut b, "max_px");
        float(&mut b, r[9]);
        key(&mut b, "ema");
        b.push(if named { 0x85 } else { 0x95 });
        for (name, bits) in ["num", "denom", "decay_duration"].into_iter().zip(&r[1..4]) {
            key(&mut b, name);
            float(&mut b, *bits);
        }
        key(&mut b, "last_sample_time");
        b.push(0xc0);
        key(&mut b, "n_samples");
        uint(&mut b, r[4]);
    }
    b
}

fn branch(nodes: Vec<ReductionNode>) -> ReductionNode {
    Nested(
        nodes
            .into_iter()
            .enumerate()
            .map(|(i, value)| ReductionRow {
                index: i as u64,
                value,
            })
            .collect(),
    )
}

fn compact(rows: &[[u64; 10]]) -> Vec<u8> {
    let count = Leaf(blake3_hash(&(rows.len() as u64).to_le_bytes()));
    let col = |i: usize| {
        Leaf(blake3_hash(
            &rows
                .iter()
                .flat_map(|r| r[i].to_le_bytes())
                .collect::<Vec<_>>(),
        ))
    };
    let tree = if rows.is_empty() {
        Nested(vec![ReductionRow {
            index: 2,
            value: count,
        }])
    } else {
        let qty = branch(vec![col(8), Leaf(blake3_hash(&[]))]);
        let tags = Nested(vec![ReductionRow {
            index: 1,
            value: Leaf(blake3_hash(&vec![0; 8 * rows.len()])),
        }]);
        let ema = branch(vec![col(1), col(2), col(3), tags, col(4)]);
        branch(vec![col(0), branch(vec![col(7), qty, col(9), ema]), count])
    };
    encode_reduction_node(&tree).unwrap()
}

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    if std::env::args().nth(1).as_deref() == Some("read") {
        let mut t = Trackers::default();
        match t.set(36, &input) {
            Ok(n) => {
                assert_eq!(n, input.len());
                println!("ok\t{}", t.code(36).unwrap());
            }
            Err(e) => {
                assert_eq!(t, Trackers::default());
                println!("err\t{e}");
            }
        }
    } else if let Some(rows) = checkpoint_root::rows(&input) {
        let node = compact(&rows);
        for data in [
            field(&rows, true),
            field(&rows, false),
            node.clone(),
            blake3_hash(&node).to_vec(),
        ] {
            for byte in data {
                print!("{byte:02x}");
            }
            println!();
        }
    } else {
        println!("unsupported");
    }
}
