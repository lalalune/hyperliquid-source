// MIT. RE-010 #3925. Model only the caller's observable handoff.
use std::io::{self, Read, Write};

fn main() {
    let mut cases = Vec::new();
    io::stdin().read_to_end(&mut cases).unwrap();
    assert_eq!(cases.len() % 132, 0);
    let mut sink = io::stdout().lock();
    for input in cases.chunks_exact(132) {
        let (actor, result) = input.split_at(20);
        let mut response = [0xcd; 128];
        let mut lookups = [0; 40];
        let mut release = [0; 16];
        if u16::from_le_bytes(result[..2].try_into().unwrap()) == 418 {
            let child = &result[32..52];
            lookups[..20].copy_from_slice(actor);
            lookups[20..].copy_from_slice(child);
            if result[8..16] != [0; 8] {
                release[..8].copy_from_slice(&result[16..24]);
                release[8..].copy_from_slice(&result[8..16]);
            }
            response[0] = 7;
            response[1..21].copy_from_slice(child);
        } else {
            response[0] = 15;
            response[16..].copy_from_slice(result);
        }
        sink.write_all(&response).unwrap();
        sink.write_all(&lookups).unwrap();
        sink.write_all(&release).unwrap();
    }
}
