mod promotion;
use node115_slice20_equal::{
    queue::{QueueKey, QueueRow, Rows},
    tag95_order::Ordered,
    tracker::{Identifier, IdentifierOps},
};
use promotion::*;
use std::io::{self, BufRead};

struct Ops {
    trace: String,
    answers: u8,
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
fn bytes(h: Header) -> [u8; 32] {
    std::array::from_fn(|i| h[i / 8].to_le_bytes()[i % 8])
}
impl IdentifierOps for Ops {
    fn check(&mut self, p: &[u8; 64]) -> bool {
        self.trace += &format!("?{}:{}", p[24], p[56]);
        let v = self.answers & 1 != 0;
        self.answers >>= 1;
        v
    }
    fn short(&mut self, h: &mut [u8; 32], k: [u8; 20]) {
        assert_eq!(k, [7; 20]);
        self.trace.push('s');
        h[24] ^= 1
    }
    fn long(&mut self, h: &mut [u8; 32], k: [u8; 32]) {
        assert_eq!(k, [7; 32]);
        self.trace.push('l');
        h[24] ^= 1
    }
}
impl Copies for Ops {
    fn clone_key(&mut self, k: &Record) -> Record {
        self.trace.push('K');
        let mut v = *k;
        v[239] ^= 255;
        v
    }
    fn clone_queue(&mut self, w: Width, mut h: Header) -> Header {
        self.trace += &format!("Q{w:?}{}", hex(&bytes(h)));
        h[1] += 123;
        h
    }
    fn clone_tree(&mut self, w: Width, r: u64, d: u64) -> [u64; 3] {
        self.trace += &format!("T{w:?}{r}:{d}");
        [r + 77, d, 9]
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let a: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let mut ops = Ops {
            trace: String::new(),
            answers: a[2] as u8,
        };
        let mut image = [0u8; 0x150];
        image[24..56].copy_from_slice(&bytes([1, 64, 0, 1]));
        image[64..304].fill(33);
        image[64..72].copy_from_slice(&a[0].to_le_bytes());
        image[304..].copy_from_slice(&bytes([1, 777, 0, 1]));
        let mut pair = [0; 64];
        for i in 0..2 {
            pair[i * 32..][..32].copy_from_slice(&bytes(a[3 + i * 4..][..4].try_into().unwrap()))
        }
        let q = || QueueKey::retained(Ordered::Slot3);
        let mut rows = Rows::from([QueueRow::new(q(), pair)]);
        let mut key: Record = std::array::from_fn(|i| i as u8);
        key[..8].copy_from_slice(&95u64.to_le_bytes());
        let id = if a[1] != 0 {
            Identifier::Short([7; 20])
        } else {
            Identifier::Long([7; 32])
        };
        let result = update(
            &mut image,
            &q(),
            key,
            |_| None,
            Some(&mut rows),
            id,
            &mut ops,
        )
        .unwrap();
        let out = match result {
            Exit::Miss => panic!(),
            Exit::Unchanged => "stop".into(),
            Exit::NullRoot(w) => format!("fault{w:?}"),
            Exit::Ready {
                original,
                long,
                short,
            } => format!(
                "ready{}{}{}",
                hex(&original),
                hex(&bytes(long)),
                hex(&bytes(short))
            ),
        };
        println!(
            "{} {} {} {}",
            ops.trace,
            hex(&image[64..]),
            hex(&rows[0].value),
            out
        );
    }
}
