use node115_certificate_caller::TimeoutRow;
fn take<'a>(bytes: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (head, tail) = bytes.split_at(n);
    *bytes = tail;
    head
}
fn number(bytes: &mut &[u8]) -> usize {
    usize::from_le_bytes(take(bytes, 8).try_into().unwrap())
}
fn main() {
    let data = std::fs::read("work/i3926-tree.bin").unwrap();
    let mut bytes = data.as_slice();
    let mut cases = 0;
    let mut rows = 0;
    assert_eq!(TimeoutRow::from_tree(&[], 0, 0, 0), Some(vec![]));
    assert!(TimeoutRow::from_tree(&[], 0, 0, 1).is_none());
    while !bytes.is_empty() {
        let n = number(&mut bytes);
        let height = number(&mut bytes);
        let count = number(&mut bytes);
        let mut nodes: Vec<_> = (0..n)
            .map(|_| {
                let size = number(&mut bytes);
                take(&mut bytes, size)
            })
            .collect();
        let actual = TimeoutRow::from_tree(&nodes, 1, height, count).unwrap();
        assert_eq!(actual.len(), count);
        for row in &actual {
            assert_eq!(row.key, take(&mut bytes, 20));
            assert_eq!(row.value.to_le_bytes(), take(&mut bytes, 8));
            assert_eq!(row.signature, take(&mut bytes, 65));
        }
        use node115_certificate_caller::{Block, Parent, Timestamp, serialize_variant_zero};
        use node115_nested_certificate_decision::{Certificate, sigmap::SigMap};
        let block = Block {
            address: [0; 20],
            hashes: vec![],
            timestamp: Timestamp {
                seconds: 0,
                nanos: 0,
            },
            parent: Parent::Composite {
                primary: Certificate {
                    pair: [0; 2],
                    f30: 0,
                    f38: 0,
                    f40: 0,
                    hash: [0; 32],
                    sigs: SigMap::tree(vec![]),
                },
                round: 0,
                timeout_rows: actual,
                optional: None,
            },
        };
        let length = number(&mut bytes);
        assert_eq!(serialize_variant_zero(&block), take(&mut bytes, length));
        assert!(TimeoutRow::from_tree(&nodes, 1, height, count + 1).is_none());
        if count > 0 {
            assert!(TimeoutRow::from_tree(&nodes, 1, height, count - 1).is_none());
        }
        let original = nodes[0];
        let mut root = original.to_vec();
        if height != 0 {
            root[0x458..0x460].copy_from_slice(&1usize.to_le_bytes());
            nodes[0] = &root;
            assert!(TimeoutRow::from_tree(&nodes, 1, height, count).is_none());
        }
        nodes[0] = original;
        let mut last = nodes[n - 1].to_vec();
        last[0x456] = 12;
        nodes[n - 1] = &last;
        assert!(TimeoutRow::from_tree(&nodes, 1, height, count).is_none());
        cases += 1;
        rows += count;
    }
    println!("{cases} trees, {rows} ordered payloads and input controls passed");
}
