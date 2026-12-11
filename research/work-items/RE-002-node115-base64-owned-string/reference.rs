use base64::{
    alphabet, encode_engine, encoded_len,
    engine::fast_portable::{FastPortable, NO_PAD, PAD},
};
use std::io::{self, BufRead};
fn main() {
    let standard = FastPortable::from(&alphabet::STANDARD, PAD);
    let unpadded = FastPortable::from(&alphabet::STANDARD, NO_PAD);
    let url_safe = FastPortable::from(&alphabet::URL_SAFE, PAD);
    for line in io::stdin().lock().lines() {
        let s = line.unwrap();
        let input = s
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            encoded_len(input.len(), true),
            Some(encode_engine(&input, &standard).len())
        );
        println!(
            "{}\t{}\t{}",
            encode_engine(&input, &standard),
            encode_engine(&input, &unpadded),
            encode_engine(&input, &url_safe)
        );
    }
}
