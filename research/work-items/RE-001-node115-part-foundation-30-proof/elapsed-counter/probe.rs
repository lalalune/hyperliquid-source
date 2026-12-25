fn main() {
    for line in std::io::stdin().lines() {
        let row = line.unwrap();
        let mut words = row.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut next = || words.next().unwrap();
        println!(
            "{}",
            remainder::wait_total_ns(next(), (next(), next()), (next(), next()))
        );
    }
}
