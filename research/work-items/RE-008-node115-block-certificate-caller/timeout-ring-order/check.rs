use node115_certificate_caller::TimeoutRow;
fn main() {
    let slots: Vec<[u8; 104]> = (0..13)
        .map(|i| std::array::from_fn(|j| (17 * i + j) as u8))
        .collect();
    let mut cases = 0;
    for line in std::fs::read_to_string("work/i3926-ring.txt")
        .unwrap()
        .lines()
    {
        let mut fields = line.split_whitespace().map(|s| s.parse::<usize>().unwrap());
        let cap = fields.next().unwrap();
        let head = fields.next().unwrap();
        let live = fields.next().unwrap();
        let rows = TimeoutRow::from_ring(&slots[..cap], head, live).unwrap();
        let expected: Vec<_> = fields
            .map(|i| TimeoutRow {
                key: slots[i][..20].try_into().unwrap(),
                value: u64::from_le_bytes(slots[i][24..32].try_into().unwrap()),
                signature: slots[i][32..97].try_into().unwrap(),
            })
            .collect();
        assert_eq!(rows, expected);
        cases += 1;
    }
    assert!(TimeoutRow::from_ring(&slots, usize::MAX, 1).is_none());
    assert!(TimeoutRow::from_ring(&slots, 26, 1).is_none());
    assert!(TimeoutRow::from_ring(&slots, 0, 14).is_none());
    assert!(TimeoutRow::from_ring(&[], 0, 1).is_none());
    assert!(
        TimeoutRow::from_ring(&[], usize::MAX, 0)
            .unwrap()
            .is_empty()
    );
    println!("{cases} ring comparisons and 5 extent controls passed");
}
