//! RE-009 #3910 Rust model for the #115 rayon collectors 0x231e880 / 0x231ef30 / 0x231eb90.
//! `vec_append` is rayon 1.10.0 src/iter/extend.rs (MIT OR Apache-2.0, (c) the Rayon developers),
//! used unchanged; the rest is MIT. Reads layouts.tsv (fn, row size, chunks len/cap) and writes
//! rust.tsv: len, capacity and FNV-1a of the collected bytes, with the fill pattern of verify.py.
use std::collections::LinkedList;
use std::io::Write;

fn vec_append<T>(vec: &mut Vec<T>, list: LinkedList<Vec<T>>) {
    vec.reserve(list.iter().map(Vec::len).sum());
    for mut other in list {
        vec.append(&mut other);
    }
}

fn pattern<const N: usize>(f: u64, chunk: u64, index: u64) -> [u8; N] {
    let seed = (f ^ chunk.wrapping_mul(0x9E3779B1) ^ index.wrapping_mul(0x85EBCA77)) & 0xFFFF_FFFF;
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = (((seed >> (8 * (i % 4))) ^ (i as u64 * 31)) & 0xFF) as u8;
    }
    out
}

fn fnv(data: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF29CE484222325;
    for b in data {
        h = (h ^ *b as u64).wrapping_mul(0x100000001B3);
    }
    h
}

fn run<const N: usize>(f: u64, chunks: &[(usize, usize)]) -> String {
    let mut list = LinkedList::new();
    for (c, &(n, cap)) in chunks.iter().enumerate() {
        let mut v: Vec<[u8; N]> = Vec::with_capacity(cap);
        assert_eq!(v.capacity(), cap);
        for i in 0..n {
            v.push(pattern::<N>(f, c as u64, i as u64));
        }
        list.push_back(v);
    }
    let mut out: Vec<[u8; N]> = Vec::new();
    vec_append(&mut out, list);
    let bytes: Vec<u8> = out.iter().flat_map(|r| r.iter().copied()).collect();
    format!("len={} cap={} fnv={:016x}", out.len(), out.capacity(), fnv(&bytes))
}

fn main() {
    let dir = std::env::args().nth(1).expect("packet directory");
    let text = std::fs::read_to_string(format!("{dir}/layouts.tsv")).unwrap();
    let mut out = std::fs::File::create(format!("{dir}/rust.tsv")).unwrap();
    writeln!(out, "# fn\trow\tchunks\tRust vec_append result (rustc 1.95.0, std LinkedList)").unwrap();
    for line in text.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        let f = u64::from_str_radix(cols[0].trim_start_matches("0x"), 16).unwrap();
        let chunks: Vec<(usize, usize)> = if cols[2] == "-" {
            Vec::new()
        } else {
            cols[2].split(';').map(|c| {
                let (n, cap) = c.split_once('/').unwrap();
                (n.parse().unwrap(), cap.parse().unwrap())
            }).collect()
        };
        let result = match cols[1] {
            "80" => run::<80>(f, &chunks),
            "48" => run::<48>(f, &chunks),
            other => panic!("row size {other}"),
        };
        writeln!(out, "{}\t{}\t{}\t{}", cols[0], cols[1], cols[2], result).unwrap();
    }
}
