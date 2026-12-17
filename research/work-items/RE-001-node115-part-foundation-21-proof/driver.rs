use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split(' ');
        let a = fields.next().unwrap().parse().unwrap();
        let b = fields.next().unwrap().parse().unwrap();
        let hex = fields.next().unwrap();
        assert!(fields.next().is_none() && hex.len() % 2 == 0);
        let data: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let result = hash::fresh_hash_bytes(a, b, &data);
        if data.len() == 8 {
            let word = u64::from_le_bytes(data.try_into().unwrap());
            assert_eq!(hash::fresh_hash(a, b, word), result);
        }
        println!("{result:016x}");
    }
}
