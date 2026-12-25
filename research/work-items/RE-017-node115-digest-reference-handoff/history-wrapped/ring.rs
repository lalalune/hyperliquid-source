fn ring(i: usize) -> VecDeque<Row> {
    let mut rows = VecDeque::with_capacity(3);
    let head = (i / 5) % 3;
    let len = (i / 15) % 4;
    for k in 0..head + len {
        let j = k.saturating_sub(head);
        let a = VecDeque::with_capacity(1 + i + j);
        let b = VecDeque::with_capacity((i + j + 4) % 5);
        rows.push_back(Row([0; 4], Nested(Map::Flat(a), Map::Flat(b))));
        if k < head {
            rows.pop_front().unwrap();
        }
    }
    assert_eq!(rows.as_slices().0.len(), len.min(3 - head));
    rows
}
