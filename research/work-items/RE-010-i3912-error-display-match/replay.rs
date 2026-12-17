fn decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn main() {
    assert_eq!(std::mem::size_of::<failure::Failure>(), 112);
    let mut seen = [false; 418];
    let mut count = 0;
    for line in include_str!("rendered.tsv").lines().skip(1) {
        let (input, expected) = line.split_once('\t').unwrap();
        let data = decode(input);
        let tag = u16::from_le_bytes([data[0], data[1]]);
        let value = failure::fixture(&data);
        assert_eq!(
            value.to_string().as_bytes(),
            decode(expected),
            "case {count} tag {tag}"
        );
        seen[tag as usize] = true;
        count += 1;
    }
    assert_eq!(count, 550);
    assert!(seen.iter().all(|v| *v));
}
