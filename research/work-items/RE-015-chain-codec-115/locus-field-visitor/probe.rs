use chain::locus_field;
use std::io::{self, Read};

fn main() {
    let mut labels = [0; 48];
    io::stdin().read_exact(&mut labels).unwrap();
    let mut out = [0; 2];
    for a in 0..128 {
        for b in 0..128 {
            for c in 0..128 {
                let raw = [a, b, c];
                let tag = labels.chunks_exact(3).position(|s| s == raw).unwrap_or(16);
                out.fill(255);
                let key = core::str::from_utf8(&raw).unwrap();
                assert_eq!(locus_field(&mut out, key), &[0, tag as u8]);
            }
        }
    }
    for key in ["", "ch", "chn ", "éx", "雪"] {
        assert_eq!(locus_field(&mut out, key), &[0, 16]);
    }
    println!("matched 2097152 ASCII triples and 5 length/Unicode controls");
}
