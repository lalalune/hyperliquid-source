// Host-only generator probe. Input is the ordered list of mnemonic identifiers.
use std::io::{self, Read};

fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let names: Vec<_> = input.lines().collect();
    let state = phf_generator::generate_hash(&names);
    let index = |name: &str, disps: &[(u32, u32)]| {
        phf_shared::get_index(&phf_shared::hash(name, &state.key), disps, names.len()) as usize
    };
    let mismatches = |disps: &[(u32, u32)]| {
        names
            .iter()
            .enumerate()
            .filter(|&(i, name)| state.map[index(name, disps)] != i)
            .count()
    };
    assert_eq!(mismatches(&state.disps), 0);
    let bucket = phf_shared::hash("EXCHANGE", &state.key).g as usize % state.disps.len();
    let mut bad = state.disps.clone();
    bad[bucket].1 ^= 1;
    assert_ne!(index("EXCHANGE", &bad), index("EXCHANGE", &state.disps));
    println!(
        "{:016x} {} {} {}",
        state.key,
        bucket,
        index("EXCHANGE", &bad),
        mismatches(&bad)
    );
    for (a, b) in state.disps {
        println!("{a} {b}");
    }
    for i in state.map {
        println!("{i}");
    }
}
