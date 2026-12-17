use node115_chain_name_codec::ChainName;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let values: Vec<usize> = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [tag, cap, len, marker, payload] = values[..] else {
            panic!("malformed input");
        };
        let result = ChainName::from_tag(tag as u8)
            .unwrap()
            .fixstr_growth(len, cap)
            .unwrap();
        assert_eq!(result.marker.unwrap_or(0), marker, "{line}");
        assert_eq!(result.payload.unwrap_or(0), payload, "{line}");
    }
}
