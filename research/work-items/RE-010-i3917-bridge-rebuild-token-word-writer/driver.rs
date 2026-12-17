include!("harness.rs");
use std::io::{self, BufRead};
use token_word_writer::{append_token_words, WordToken};
fn dynamic(out: &mut Vec<[u8; 32]>, bytes: &[u8]) {
    // Test spy: records forwarding, not a replacement for the dynamic encoder.
    let mut header = [0xd2; 32];
    header[24..].copy_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.push(header);
    for part in bytes.chunks(32) {
        let mut word = [0xee; 32];
        word[..part.len()].copy_from_slice(part);
        out.push(word);
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<_> = line.split_whitespace().collect();
        let tag: u8 = fields[0].parse().unwrap();
        let capacity: usize = fields[1].parse().unwrap();
        let payload = if fields[2] == "-" {
            Vec::new()
        } else {
            fields[2]
                .as_bytes()
                .chunks(2)
                .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let address: [u8; 20] = if tag == 0 {
            payload.clone().try_into().unwrap()
        } else {
            [0; 20]
        };
        let mut limbs = [0; 4];
        if tag == 3 || tag == 4 {
            for (n, chunk) in payload.chunks_exact(8).enumerate() {
                limbs[n] = u64::from_le_bytes(chunk.try_into().unwrap());
            }
        }
        let token = match tag {
            0 => WordToken::Address(&address),
            1 => WordToken::FixedBytes(&payload),
            2 => WordToken::Bytes(&payload),
            3 => WordToken::Int(&limbs),
            4 => WordToken::Uint(&limbs),
            5 => WordToken::Bool(payload[0] != 0),
            6 => WordToken::String(&payload),
            7 => WordToken::FixedArray,
            8 => WordToken::Array,
            9 => WordToken::Tuple,
            _ => unreachable!(),
        };
        let mut out = Vec::with_capacity(capacity);
        out.push([0xa5; 32]);
        let ok = append_token_words(&mut out, token, dynamic).is_ok();
        print!("{}:", if ok { "ok" } else { "err" });
        for byte in out.iter().flatten() {
            print!("{byte:02x}");
        }
        println!();
    }
}
