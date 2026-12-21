fn direct_prefixes(i: usize, changes: &[Change<'_>], line: &[u8]) -> usize {
    let row = (Stamp(stamp(i)), Batch(changes));
    let full = serde_json::ser::format_account(&row).unwrap();
    assert_eq!(full.as_bytes(), &line[..line.len() - 1]);
    for n in 0..=line.len() + 1 {
        let mut out = Partial {
            buf: Vec::new(),
            remaining: n,
        };
        let result = serde_json::Serializer::new(&mut out).emit_batch(&row);
        assert_eq!(result.is_ok(), n + 1 >= line.len());
        if let Err(e) = result {
            assert!(e.is_io());
        } else {
            assert_eq!(out.write_all(b"\n").is_ok(), n >= line.len());
        }
        assert_eq!(out.buf, &line[..n.min(line.len())]);
    }
    line.len() + 2
}

#[test]
fn projected_short_writes() {
    let changes = fs::read("diffs.bin").unwrap();
    let snapshots = fs::read("snapshots.bin").unwrap();
    let d: Vec<_> = changes.split_inclusive(|b| *b == b'\n').collect();
    let s: Vec<_> = snapshots.split_inclusive(|b| *b == b'\n').collect();
    let mut count = direct_prefixes(0, &[], d[0]);
    for i in 0..4 {
        count += direct_prefixes(i, &[diff(i)], d[i + 1]);
    }
    for i in 0..3 {
        let map = ring(SIZES[i]);
        count += direct_prefixes(i, &[Change::Snapshot(&map)], s[3 * i]);
    }
    let tree = L1Map::Tree((0..2).map(pair).collect());
    count += direct_prefixes(3, &[diff(255), Change::Snapshot(&tree), diff(0)], s[7]);
    println!("direct compact frame limits {count}");
}
