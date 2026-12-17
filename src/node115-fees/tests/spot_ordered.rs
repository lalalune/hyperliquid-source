use node115_fees::spot_ordered::OrderedBalances;

fn put(node: &mut [u8], offset: usize, word: u64) {
    node[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
}

#[test]
fn ordered_matrix() {
    for (height, width) in [(0, 1), (0, 11), (1, 5), (2, 5), (2, 11)] {
        let count = (width + 1usize).pow(height + 1) - 1;
        let mut nodes = vec![[0u8; 464]; count / width];
        for (i, node) in nodes.iter_mut().enumerate() {
            if i > 0 {
                put(node, 0, (1 + (i - 1) / (width + 1)) as u64);
                node[0x168] = ((i - 1) % (width + 1)) as u8;
            }
            node[0x16a] = width as u8;
            for j in 0..=width {
                put(node, 0x170 + j * 8, (i * (width + 1) + j + 2) as u64);
                if j < width {
                    let key = (i * 16 + j) as u64;
                    put(node, 8 + j * 8, key);
                    put(node, 96 + j * 24, !key);
                }
            }
        }
        let resolve = |p: u64| Some(nodes[p as usize - 1].as_slice());
        let entries = OrderedBalances::new(1, height.into(), count, &resolve);
        for (i, (asset, amount)) in entries.enumerate() {
            println!("O {height} {width} {i} {asset} {amount}");
        }
    }
}

#[test]
fn empty_and_prefix() {
    for (root, count) in [(0, 7), (1, 0)] {
        assert_eq!(
            OrderedBalances::new(root, 99, count, &|_| panic!()).next(),
            None
        );
    }
    let mut leaf = [0; 364];
    leaf[0x16a] = 2;
    let resolve = |_| Some(leaf.as_slice());
    let mut cursor = OrderedBalances::new(1, 0, 1, &resolve);
    assert_eq!(cursor.next(), Some((0, 0)));
    assert_eq!(cursor.next(), None);
}

#[test]
#[should_panic(expected = "balance tree exhausted early")]
fn overstated_count() {
    let mut leaf = [0; 364];
    leaf[0x16a] = 1;
    OrderedBalances::new(1, 0, 2, &|_| Some(&leaf)).count();
}
