use node115_margin_tree_range::{Tree, LEAF_BYTES};
use std::collections::{BTreeMap, VecDeque};
use tier_binding::{Metadata, Snapshot, Stop};
use tier_search::Row;

fn main() {
    let mut globals = [[0; 4]; 50];
    let mut allocations = BTreeMap::new();
    let mut trees = BTreeMap::new();
    let mut flat = VecDeque::with_capacity(24);
    let mut outer = BTreeMap::new();
    for i in 0..74_u32 {
        let id = i as u64 + 100;
        let mut rows = vec![[0xaa; 40]; 5];
        let mut leaf = vec![0xbb; LEAF_BYTES];
        leaf[0x160..0x168].fill(0);
        leaf[0x1c2..0x1c4].copy_from_slice(&3_u16.to_le_bytes());
        let h = i as usize % 5;
        for (j, k) in [1_u64, 6, u64::MAX].iter().enumerate() {
            let v = (i * 3 + j as u32) as u8;
            let row = &mut rows[(h + j) % 5];
            row[..8].copy_from_slice(&k.to_le_bytes());
            row[32] = v;
            leaf[32 * j + 24] = v;
            let at = 0x168 + 8 * j;
            leaf[at..at + 8].copy_from_slice(&k.to_le_bytes());
        }
        let desc = match i {
            51 => [0, 8, 0, 0],
            52 => [1 << 63, 0, 0, 0],
            53 => [5, id, 5, 3],
            54 => [5, id, 0, 6],
            55 => [4, id, 0, 3],
            56 => [1 << 63, id, 1, 3],
            _ if i % 2 == 0 => [5, id, h as u64, 3],
            _ => [1 << 63, id, 0, 3],
        };
        allocations.insert(id, rows);
        trees.insert((id, 0), Tree::validate(id, 0, [(id, leaf)].into()).unwrap());
        if i < 50 {
            globals[i as usize] = desc;
        } else {
            let key = if i == 73 { u32::MAX } else { i };
            let mut payload = [u64::MAX; 8];
            payload[3..7].copy_from_slice(&desc);
            outer.insert(key, payload);
            flat.push_back(Row { key, payload });
        }
    }
    for shift in 0..24 {
        if shift > 0 {
            let r = flat.pop_front().unwrap();
            flat.push_back(r);
            for (r, (&key, &payload)) in flat.iter_mut().zip(&outer) {
                *r = Row { key, payload };
            }
        }
        for ready in [false, true] {
            let snapshot = Snapshot {
                globals: ready.then_some(&globals),
                metadata: if shift == 0 {
                    Metadata::Tree(&outer)
                } else {
                    Metadata::Flat(&flat)
                },
                allocations: &allocations,
                trees: &trees,
            };
            for key in (0..=75_u32).chain([u32::MAX - 1, u32::MAX]) {
                for size in [1_i64, -2, i64::MIN] {
                    for mark in [0_u64, 1, 3, 5, 6, 7, i64::MAX as u64] {
                        if size.checked_mul(mark as i64).is_none() {
                            continue;
                        }
                        let mut position = [0xa5; 60];
                        position[16..24].copy_from_slice(&size.to_le_bytes());
                        position[56..60].copy_from_slice(&key.to_le_bytes());
                        let mut row = [0; 96];
                        row[32..40].copy_from_slice(&mark.to_le_bytes());
                        let selected =
                            selection::select(selection::View::Direct(&[row]), 0, size, 0).unwrap();
                        let value = match snapshot.range_byte(&selected, &position) {
                            Ok(v) => v as i32,
                            Err(Stop::Initialize) => -1,
                            Err(Stop::MissingMetadata) => -2,
                            Err(Stop::InvalidSnapshot) => -3,
                            Err(Stop::Arithmetic) => -4,
                        };
                        println!("{value}");
                    }
                }
            }
        }
    }
}
