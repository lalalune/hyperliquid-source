#[cfg(test)]
mod tests {
    use super::{
        account::{Account, Position},
        map::AssetMap,
        meta::{Leverage, Meta, Oracle, OracleRow},
        scan::ranked_all,
    };
    use indexmap::IndexMap;

    #[test]
    fn filtered_chunks_keep_insertion_order_and_both_user_copies() {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        let oracle = Oracle {
            rows: vec![OracleRow {
                prefix: [0; 4],
                mark: 10,
                suffix: [0; 7],
            }],
        };
        let meta = Meta { words: [0; 4] };
        let mut accounts = IndexMap::new();
        // Reverse key order distinguishes concatenation from a key sort.
        for id in (1..=128u8).rev() {
            let position = Position {
                leverage: Leverage::Isolated(1, 20),
                size: [2, 0, -1, 2][usize::from(id % 4)],
                entry: 10,
                table: 0,
                words: [0; 3],
            };
            let asset = if id % 4 == 3 { 1 } else { 0 };
            accounts.insert(
                [id; 20],
                Account {
                    positions: AssetMap::Flat([(asset, position)].into()),
                    rest: [0; 11],
                },
            );
        }
        pool.install(|| {
            for (side, residue, score) in [(true, 0, 0.5), (false, 2, 1e-8)] {
                let expected: Vec<_> = (1..=128u8)
                    .rev()
                    .filter(|id| id % 4 == residue)
                    .map(|id| ([id; 20], (score, [id; 20])))
                    .collect();
                assert_eq!(ranked_all(&accounts, 0, side, &oracle, &meta), expected);
            }
            // Absent positions must be discarded before indexing the one-row oracle.
            assert!(ranked_all(&accounts, 2, true, &oracle, &meta).is_empty());
        });
    }
}
