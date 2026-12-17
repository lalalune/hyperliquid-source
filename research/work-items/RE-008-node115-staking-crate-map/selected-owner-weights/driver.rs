use node115_staking::snapshot::SelectedOwners;
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mask: u8 = fields.next().unwrap().parse().unwrap();
        let protected = (0..6)
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| [i; 20])
            .collect();
        let rows = SelectedOwners(
            fields
                .enumerate()
                .map(|(i, s)| ([i as u8; 20], s.parse().unwrap()))
                .collect(),
        );
        for w in rows.voting_weights(&protected).values() {
            print!("{w} ");
        }
        println!();
    }
}
