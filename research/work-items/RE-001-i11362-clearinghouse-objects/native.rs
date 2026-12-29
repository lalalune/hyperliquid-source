// SPDX-License-Identifier: MIT
// Native logical projection over the same stored types as the object probe.
use std::io::Write;
use trackers::{Bound, Pdi, PerpMeta, StoredTable, StoredTier, TierMap, TokenName};
use votes::MarginTableId;

fn wrapped<T>(mut rows: Vec<T>, head: usize) -> VecDeque<T> {
    rows.rotate_right(head);
    let mut queue = VecDeque::from(rows);
    for _ in 0..head {
        let first = queue.pop_front().unwrap();
        queue.push_back(first);
    }
    if head != 0 {
        assert_eq!(queue.as_slices().1.len(), head);
    }
    queue
}

fn bound(i: u64) -> Ntl {
    Ntl(NtlPriv(i * i + 7 * i))
}

fn table(n: u64, j: u64) -> StoredTable {
    let length = match j {
        0 => n,
        11 => 65,
        7 | 16 | 31 | 64 => 2,
        _ => 1,
    };
    let tiers = (0..length).map(|i| {
        let row = StoredTier {
            next: (i + 1 < length).then(|| Bound(bound(i + 1).0 .0)),
            deduction: Ntl(NtlPriv(300 + j * 5 + i)),
            leverage: ((16 - i % 12) as u8).try_into().unwrap(),
        };
        (bound(i), row)
    });
    StoredTable {
        description: format!("entry-{j}"),
        tiers: match length {
            65 => TierMap::Tree(tiers.collect()),
            64 => TierMap::Flat(wrapped(tiers.collect(), 39)),
            _ => TierMap::Flat(tiers.collect()),
        },
        collateral_token: Token(800 + j),
    }
}

fn meta(n: u64) -> PerpMeta {
    let tables = (0..n).map(|j| {
        (
            MarginTableId(((j + 1) as u32).try_into().unwrap()),
            table(n, j),
        )
    });
    let store = match n {
        65 => Store::Large(tables.collect()),
        64 => Store::Small(wrapped(tables.collect(), 51)),
        _ => Store::Small(tables.collect()),
    };
    PerpMeta {
        universe: Vec::new(),
        pdi: Pdi(0),
        margin_table_id_to_margin_table: L1Map { store },
        collateral_token: Token(1),
        collateral_token_name: TokenName("Test".to_owned()),
    }
}

fn emit_tier(out: &mut Vec<u8>, lower: Ntl, row: &StoredTier) {
    out.extend(lower.0 .0.to_le_bytes());
    out.push(row.next.is_some().into());
    if let Some(next) = &row.next {
        out.extend(next.0.to_le_bytes());
    }
    out.extend(row.deduction.0 .0.to_le_bytes());
    out.push(row.leverage.get());
}

fn emit_table(out: &mut Vec<u8>, count: usize, id: MarginTableId, t: &StoredTable) {
    out.extend((count as u32).to_le_bytes());
    out.extend(id.0.get().to_le_bytes());
    out.extend(t.collateral_token.0.to_le_bytes());
    out.extend((t.description.len() as u32).to_le_bytes());
    out.extend(t.description.as_bytes());
    match &t.tiers {
        TierMap::Flat(rows) => {
            assert!(rows.len() <= 64);
            out.extend((rows.len() as u32).to_le_bytes());
            for (lower, tier) in rows {
                emit_tier(out, *lower, tier);
            }
        }
        TierMap::Tree(rows) => {
            assert_eq!(rows.len(), 65);
            out.extend((rows.len() as u32).to_le_bytes());
            for (lower, tier) in rows {
                emit_tier(out, *lower, tier);
            }
        }
    }
}

fn project(state: &[PerpMeta]) -> Vec<u8> {
    let mut out = Vec::new();
    for meta in state {
        match &meta.margin_table_id_to_margin_table.store {
            Store::Small(rows) => {
                assert!(rows.len() <= 64);
                for (id, t) in rows {
                    emit_table(&mut out, rows.len(), *id, t);
                }
            }
            Store::Large(rows) => {
                assert_eq!(rows.len(), 65);
                for (id, t) in rows {
                    emit_table(&mut out, rows.len(), *id, t);
                }
            }
        }
    }
    out
}

fn main() {
    let mut source = vec![meta(1), meta(64), meta(65)];
    let copy = source.clone();
    let expected = project(&source);
    let Store::Small(rows) = &mut source[1].margin_table_id_to_margin_table.store else {
        panic!()
    };
    let first = &mut rows[0].1;
    first.description.clear();
    let TierMap::Flat(tiers) = &mut first.tiers else {
        panic!()
    };
    tiers[0].1.next = None;
    assert_ne!(project(&source), expected);
    drop(source);
    let restored = copy.clone();
    drop(copy);
    let result = project(&restored);
    assert_eq!(result, expected);
    std::io::stdout().write_all(&result).unwrap();
}
