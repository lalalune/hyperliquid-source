use node115_spot_scalar_conversions::*;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let mut value = [0xa5; 104];
        for (offset, w) in [8, 16, 48, 64].into_iter().zip(&v) {
            value[offset..offset + 8].copy_from_slice(&w.to_le_bytes());
        }
        let prior = value;
        let time = std::array::from_fn(|i| i as u8 + 13);
        let account = std::array::from_fn(|i| i as u8 + 57);
        let action = advance_side_two(&mut value, v[4], time, account);
        assert_eq!(&prior[..64], &value[..64]);
        assert_eq!(&prior[84..], &value[84..]);
        let payload = match action {
            SideTwoAction::Signal(tag) => tag.to_le_bytes().to_vec(),
            SideTwoAction::Queue(bytes) => bytes.to_vec(),
        };
        for b in value[64..84].iter().chain(&payload) {
            print!("{b:02x}");
        }
        println!();
    }
}
