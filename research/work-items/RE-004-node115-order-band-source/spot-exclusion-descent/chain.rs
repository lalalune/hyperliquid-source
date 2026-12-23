include!("../../../../src/node115-spot-price-band/tests/tree.rs");

fn layout(case: &str, k: u64) -> (u64, Vec<Vec<u8>>) {
    let below = k.wrapping_sub(3);
    let pair = [below, k + 3];
    let leaf = if case.ends_with("_hit") {
        vec![k - 2, k, k + 1]
    } else {
        vec![k - 2, k + 1]
    };
    let low = node(&[k.wrapping_sub(12)], &[]);
    let right = node(&[k - 5, k - 2], &[]);
    match case {
        "none" => (0, vec![]),
        "root_hit" => (0, vec![node(&[below, k, k + 3], &[])]),
        "root_miss" => (0, vec![node(&pair, &[])]),
        "leaf_hit" | "leaf_miss" => (1, vec![node(&pair, &[3, 2, 3]), node(&leaf, &[]), low]),
        "leaf_above" => (1, vec![node(&[k - 4, below], &[3, 3, 2]), right, low]),
        "deep_above" => (
            2,
            vec![
                node(&[k.wrapping_sub(100)], &[2, 2]),
                node(&[k.wrapping_sub(50), k.wrapping_sub(20)], &[3, 3, 3]),
                right,
            ],
        ),
        "deep_hit" | "deep_miss" => (
            2,
            vec![
                node(&[k + 100], &[2, 3]),
                node(&pair, &[3, 3, 3]),
                node(&leaf, &[]),
            ],
        ),
        _ => panic!("unknown fixture"),
    }
}

#[test]
fn retained_chain() {
    let mut totals = [0; 4];
    for (i, line) in include_str!("../../RE-004-order-band-gates-115/chain-runs.tsv")
        .lines()
        .skip(1)
        .enumerate()
    {
        let c: Vec<_> = line.split('\t').collect();
        if c[1].starts_with("multi") || c[2].starts_with("multi") {
            continue;
        }
        let n = |j: usize| c[j].parse::<u64>().unwrap();
        let k = n(4);
        let (height, bytes) = layout(c[0], k);
        let nodes: Vec<_> = bytes
            .iter()
            .enumerate()
            .map(|(j, b)| (j as u64 + 1, b.as_slice()))
            .collect();
        let mut tokens = vec![[0; 32]; n(6) as usize];
        tokens[n(5) as usize][..8].copy_from_slice(&k.to_le_bytes());
        let mut route = [[0; 24]];
        route[0][8..16]
            .copy_from_slice(&(if c[1] == "single_hit" { k } else { k ^ 256 }).to_le_bytes());
        route[0][16] = 0x51;
        let mut available = [[0; 160]];
        available[0][152] = if c[2] == "single_hit" { 0x51 } else { 0x11 };
        let meta = Metadata {
            tokens: &tokens,
            excluded: Exclusions::Tree {
                root: u64::from(!nodes.is_empty()),
                height,
                nodes: &nodes,
            },
            routes: Entries {
                rows: &route[..usize::from(c[1] != "none")],
                probe: None,
            },
            available: Entries {
                rows: &available[..usize::from(c[2] != "none")],
                probe: None,
            },
        };
        let d = spot(
            &meta,
            n(5) as usize,
            n(3),
            if i < 1323 { 1000 } else { 100 },
            0.5,
        )
        .unwrap();
        let mut actual = format!("{:#x}", d.status);
        if let Some(v) = d.band_percent {
            actual.push_str(&format!(" {:#x}", v.to_bits()));
        }
        assert_eq!(actual, c[7], "row {}", i + 2);
        totals[match d.status {
            0x63 => 0,
            0x100 => 1,
            0x195 => 2,
            0x1a2 => 3,
            _ => unreachable!(),
        }] += 1;
    }
    println!("0x63,0x100,0x195,0x1a2 = {totals:?}");
    assert_eq!(totals, [108, 11, 121, 20]);
}
