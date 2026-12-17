use node115_validator_epoch_ring::{EpochLookup, InvalidView, lookup_epoch};
use std::collections::BTreeMap;
fn put(b: &mut [u8], off: usize, n: u64) {
    b[off..off + 8].copy_from_slice(&n.to_le_bytes());
}
fn descriptor(fields: [u64; 4]) -> [u8; 48] {
    let mut b = [0; 48];
    for (i, n) in fields.into_iter().enumerate() {
        put(&mut b, i * 8, n);
    }
    b
}
fn signer(i: u64) -> [u8; 20] {
    let mut b = [0x93; 20];
    b[..8].copy_from_slice(&i.to_le_bytes());
    b[16..].copy_from_slice(&(i as u32).to_be_bytes());
    b
}
fn check(map: &[u8; 48], arena: &BTreeMap<u64, Vec<u8>>, rows: &[[u8; 20]]) -> usize {
    let selected = EpochLookup::Selected {
        epoch: 99,
        members: map,
    };
    let mut count = 0;
    for i in 0..rows.len() + 2 {
        let s = signer(i as u64);
        for byte in [0, 15, 16, 19, 20] {
            let mut probe = s;
            if byte < 20 {
                probe[byte] ^= 1;
            }
            assert_eq!(
                selected.contains_signer(&probe, |p| arena.get(&p).map(Vec::as_slice)),
                Ok(rows.contains(&probe))
            );
            count += 1;
        }
    }
    count
}
#[test]
fn all_ring_heads_spare_slots_and_full_width_signers() {
    let mut cases = 0;
    for live in [0, 1, 2, 3, 11, 12, 33] {
        for spare in 0..3 {
            let cap = (live + spare).max(1);
            for head in 0..cap {
                let rows: Vec<_> = (0..live).map(|i| signer((i / 2) as u64)).collect();
                let mut data = vec![0xa5; cap * 104];
                for (i, s) in rows.iter().enumerate() {
                    let at = ((head + i) % cap) * 104;
                    data[at + 64..at + 84].copy_from_slice(s);
                }
                let arena = BTreeMap::from([(8, data)]);
                for raw_head in [head, head + cap] {
                    cases += check(
                        &descriptor([cap as u64, 8, raw_head as u64, live as u64]),
                        &arena,
                        &rows,
                    );
                }
            }
        }
    }
    println!("ring comparisons {cases}");
}
fn tree(
    arena: &mut BTreeMap<u64, Vec<u8>>,
    height: usize,
    width: usize,
    parent: u64,
    edge: usize,
    next: &mut u64,
    rows: &mut Vec<[u8; 20]>,
) -> u64 {
    let address = *next;
    *next += 0x1000;
    let mut b = vec![0; if height == 0 { 0x488 } else { 0x4e8 }];
    put(&mut b, 0x160, parent);
    b[0x480..0x482].copy_from_slice(&(edge as u16).to_le_bytes());
    b[0x482..0x484].copy_from_slice(&(width as u16).to_le_bytes());
    for slot in 0..=width {
        if height > 0 {
            let child = tree(arena, height - 1, width, address, slot, next, rows);
            put(&mut b, 0x488 + slot * 8, child);
        }
        if slot < width {
            let s = signer((rows.len() / 2) as u64);
            rows.push(s);
            b[slot * 32..slot * 32 + 8].copy_from_slice(&(rows.len() as u64).to_be_bytes());
            b[0x168 + slot * 72 + 32..0x168 + slot * 72 + 52].copy_from_slice(&s);
        }
    }
    arena.insert(address, b);
    address
}
#[test]
fn trees_cover_parent_edges_internal_values_and_length() {
    let mut comparisons = 0;
    for (height, width) in [
        (0, 0),
        (0, 1),
        (0, 11),
        (1, 1),
        (1, 2),
        (1, 11),
        (2, 2),
        (3, 2),
    ] {
        let mut arena = BTreeMap::new();
        let mut rows = vec![];
        let root = tree(&mut arena, height, width, 0, 0, &mut 0x1000, &mut rows);
        let map = descriptor([1 << 63, root, height as u64, rows.len() as u64]);
        comparisons += check(&map, &arena, &rows);
        // The iterator's remaining count is authoritative, including zero.
        for prefix in 0..=rows.len() {
            let map = descriptor([1 << 63, root, height as u64, prefix as u64]);
            let s = signer((prefix / 2) as u64);
            assert_eq!(
                EpochLookup::Selected {
                    epoch: 0,
                    members: &map
                }
                .contains_signer(&s, |p| arena.get(&p).map(Vec::as_slice)),
                Ok(rows[..prefix].contains(&s))
            );
            comparisons += 1;
        }
    }
    println!("tree comparisons {comparisons}");
}
#[test]
fn outer_epoch_composition_and_local_boundaries() {
    let mut arena = BTreeMap::new();
    let mut rows = vec![];
    let root = tree(&mut arena, 1, 2, 0, 0, &mut 0x1000, &mut rows);
    let members = descriptor([1 << 63, root, 1, rows.len() as u64]);
    let mut epochs = vec![0; 4 * 56];
    put(&mut epochs, 3 * 56, 99);
    epochs[3 * 56 + 8..4 * 56].copy_from_slice(&members);
    let map = descriptor([4, 8, 3, 1]);
    arena.insert(8, epochs);
    for epoch in [0, 98, 99, 100, u64::MAX] {
        let selected = lookup_epoch(map[..32].try_into().unwrap(), epoch, |p| {
            arena.get(&p).map(Vec::as_slice)
        })
        .unwrap();
        assert_eq!(
            selected.contains_signer(&rows[0], |p| arena.get(&p).map(Vec::as_slice)),
            Ok(epoch == 99)
        );
    }
    assert_eq!(
        EpochLookup::Missing.contains_signer(&[0; 20], |_| panic!()),
        Ok(false)
    );
    let empty = descriptor([1 << 63, 0, 999, 999]);
    assert_eq!(
        EpochLookup::Selected {
            epoch: 0,
            members: &empty
        }
        .contains_signer(&[0; 20], |_| panic!()),
        Ok(false)
    );
    // An early match must not skip a later subtree. Missing storage is a local
    // view rejection; this does not claim native malformed-memory behavior.
    let right = u64::from_le_bytes(arena[&root][0x498..0x4a0].try_into().unwrap());
    arena.remove(&right);
    assert_eq!(
        EpochLookup::Selected {
            epoch: 0,
            members: &members
        }
        .contains_signer(&rows[0], |p| arena.get(&p).map(Vec::as_slice)),
        Err(InvalidView::Bounds)
    );
    for fields in [
        [1, 8, 0, 2],
        [1, 8, 2, 1],
        [u64::MAX, 8, 0, 1],
        [1, 0, 0, 1],
        [1 << 63, root, 65, 1],
    ] {
        let d = descriptor(fields);
        assert_eq!(
            EpochLookup::Selected {
                epoch: 0,
                members: &d
            }
            .contains_signer(&[0; 20], |_| Some(&[])),
            Err(InvalidView::Bounds)
        );
    }
}
