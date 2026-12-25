use vault_quote::{lending_quote, Side::*};
fn main() {
    let mut count = 0;
    for input in std::io::stdin().lines() {
        let line = input.unwrap();
        let [ceil, a, b, tag, value]: [u64; 5] = line
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let (side, indices, amounts) = if ceil == 1 {
            (FirstCeil, [a, 1], [b, 1])
        } else {
            (SecondFloor, [0, a], [0, b])
        };
        let got = lending_quote(side, Some(indices), || Some(amounts));
        assert_eq!(got.map_or_else(|e| (e as u64, 0), |x| (0, x)), (tag, value));
        count += 1;
    }
    assert_eq!(count, 10162);
    println!("{count} quotes agreed");
}
