use node115_certificate_caller::replay_timeout_tree;
use node115_nested_certificate_decision::{
    Context, StakeSetProvider,
    stake::{StakeMap, StakeSet},
};
use node115_tree_next::{Node, Outcome, State, advance};

struct Provider(StakeSet);
impl StakeSetProvider for Provider {
    fn stake_set(&self, _: &Context, _: u64) -> Option<&StakeSet> {
        Some(&self.0)
    }
}

fn num(buf: &[u8], at: usize) -> usize {
    usize::from_le_bytes(buf[at..at + 8].try_into().unwrap())
}
fn take<'a>(buf: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (a, b) = buf.split_at(n);
    *buf = b;
    a
}
fn next(buf: &mut &[u8]) -> usize {
    num(take(buf, 8), 0)
}
fn main() {
    let data = std::fs::read("work/i3926-tree.bin").unwrap();
    let mut buf = data.as_slice();
    let context = Context {
        pair: [0; 2],
        quorum_fraction_bits: 0,
    };
    let mut cases = 0;
    let mut total = 0;
    while !buf.is_empty() {
        let n = next(&mut buf);
        let height = next(&mut buf);
        let count = next(&mut buf);
        let nodes: Vec<_> = (0..n)
            .map(|_| {
                let len = next(&mut buf);
                take(&mut buf, len)
            })
            .collect();
        let rows = take(&mut buf, count * 93);
        let size = next(&mut buf);
        take(&mut buf, size);
        let arena: Vec<_> = nodes
            .iter()
            .map(|b| {
                let len = b[0x456] as usize;
                Node {
                    parent: num(b, 0x370).checked_sub(1),
                    parent_edge: b[0x454] as usize,
                    keys: (0..len)
                        .map(|i| b[0x378 + i * 20..][..20].try_into().unwrap())
                        .collect(),
                    values: (0..len).map(|i| num(b, i * 80) as u64).collect(),
                    children: b[0x458..].chunks_exact(8).map(|x| num(x, 0) - 1).collect(),
                }
            })
            .collect();
        let h = height as u64;
        let mut state = State {
            words: [1, 0, 1, h, 1, 0, 1, h, count as u64],
        };
        let mut max = 0;
        let mut stakes = std::collections::BTreeMap::new();
        for row in rows.chunks_exact(93) {
            let Outcome::Item { node, index } = advance(&arena, &mut state) else {
                panic!()
            };
            let key = arena[node].keys[index];
            let value = arena[node].values[index];
            assert_eq!(key, row[..20]);
            assert_eq!(value, num(row, 20) as u64);
            stakes.insert(key, 1);
            max = max.max(value);
        }
        assert_eq!(advance(&arena, &mut state), Outcome::Empty);
        let provider = Provider(StakeSet {
            validators: stakes.keys().copied().collect(),
            validator_count: stakes.len() as u64,
            stakes: StakeMap::tree(stakes),
        });
        let mut tc = [0; 144];
        for (i, x) in [
            (48, max),
            (104, 1 << 63),
            (112, 1),
            (120, h),
            (128, count as u64),
            (136, u64::MAX),
        ] {
            tc[i..i + 8].copy_from_slice(&x.to_le_bytes());
        }
        let expected: Vec<u8> = state.words.into_iter().flat_map(u64::to_le_bytes).collect();
        for success in [false, true] {
            let mut out = [67; 72];
            replay_timeout_tree(
                &mut out,
                &tc,
                0,
                &context,
                &provider,
                [0; 72],
                &nodes,
                |dst, _, _| {
                    assert_eq!(dst.as_slice(), expected);
                    dst[0] = if success { 46 } else { 5 };
                },
                |dst, _, _, _, actual| {
                    assert!(success);
                    assert_eq!(actual.len(), count);
                    for (row, raw) in actual.iter().zip(rows.chunks_exact(93)) {
                        assert_eq!(row.key, raw[..20]);
                        assert_eq!(row.value, num(raw, 20) as u64);
                        assert_eq!(row.signature, raw[28..]);
                    }
                    dst[0] = 46;
                },
            )
            .unwrap();
            let mut result = [67; 72];
            if count == 0 {
                result[0] = 8;
            } else if success {
                result[0] = 46;
            } else {
                result.copy_from_slice(&expected);
                result[0] = 5;
            }
            assert_eq!(out, result);
            cases += 1;
        }
        total += count;
        println!("height={height} count={count} cursor={:?}", state.words);
    }
    assert_eq!((cases, total), (36, 382));
    println!("36/36 results, 382/382 ordered rows");
}
