use evm::precompiles::*;
use std::io::BufRead;
fn main() {
    let mut count = 0;
    for line in std::io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let state = SpotReadState {
            spot_tokens: &[0],
            token_spots: &[vec![], vec![301; v[2] as usize], vec![302; v[3] as usize]],
            pairs: &[(7, [v[0], v[1]])].into(),
            token_pairs: &[(0, 7)].into(),
        };
        let got = match state.complement_price(0, v[4]).unwrap() {
            Ok((i, p)) => [i as u64, p],
            Err(e) => [e as u64, 0],
        };
        assert_eq!(got, &v[5..]);
        count += 1;
    }
    assert_eq!(count, 648);
    println!("matched {count} result pairs");
}
