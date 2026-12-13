// Run unchanged against both versions of the action handler.
fn main() {
    let mut matches = 0;
    let mut previous = 0;
    for row in include_str!("vectors.tsv").lines().skip(1) {
        let cols: Vec<_> = row.split('\t').collect();
        let height = cols[0].parse::<u64>().unwrap();
        let word = |s: &str| -> [u8; 32] {
            std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        };
        let result = action_dispatch::digest_vote::vote_digest(height, &word(cols[1]));
        matches += usize::from(result == word(cols[3]));
        previous += usize::from(result == word(cols[5]));
        println!("{height}\t{}", result.map(|b| format!("{b:02x}")).concat());
    }
    println!("BLAKE3={matches} SHA-256={previous}");
    assert_eq!((matches, previous), (13, 0));
}
