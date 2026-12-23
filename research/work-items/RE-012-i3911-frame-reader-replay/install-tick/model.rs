fn tick(deadline: u128, origin: u128) -> u128 {
    deadline
        .saturating_sub(origin)
        .div_ceil(1_000_000)
        .min(u128::from(u64::MAX - 2))
}

fn main() {
    const SEC: u128 = 1_000_000_000;
    for tag in [0, 1] {
        let mut cases = Vec::new();
        for ns in [
            0,
            1,
            999_999,
            1_000_000,
            1_000_001,
            999_000_000,
            999_000_001,
            999_999_999,
        ] {
            for origin in [7 * SEC + 1, 8 * SEC, 8 * SEC + 999_000_001, 10 * SEC] {
                cases.push((8 * SEC + ns, origin));
            }
        }
        for ms in u128::from(u64::MAX) - 4..=u128::from(u64::MAX) + 1 {
            cases.push((ms * 1_000_000, 0));
        }
        cases.push((i64::MAX as u128 * SEC, 0));
        for (d, o) in cases {
            println!(
                "{tag} {} {} {} {} {}",
                d / SEC,
                d % SEC,
                o / SEC,
                o % SEC,
                tick(d, o)
            );
        }
    }
}
