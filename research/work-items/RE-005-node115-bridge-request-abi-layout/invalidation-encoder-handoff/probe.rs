use node115_bridge_request_abi::invalidation::{encoder_input, TokenError, TokenStorage};
use std::io::{self, BufRead};

struct Arena {
    next: u64,
    fail: usize,
    blocks: Vec<(u64, Vec<u8>)>,
}
impl TokenStorage for Arena {
    fn reserve(&mut self, n: u64) -> Option<u64> {
        print!(" alloc={n}");
        if self.blocks.len() == self.fail {
            return None;
        }
        let ptr = self.next;
        self.next += (n + 15) & !15;
        self.blocks.push((ptr, vec![0xa5; n as usize]));
        Some(ptr)
    }
    fn write(&mut self, addr: u64, data: &[u8]) {
        let (base, block) = self
            .blocks
            .iter_mut()
            .rev()
            .find(|(p, _)| *p <= addr)
            .unwrap();
        let offset = (addr - *base) as usize;
        block[offset..offset + data.len()].copy_from_slice(data);
    }
    fn release(&mut self, addr: u64, n: u64) {
        print!(" free={addr:x}/{n}")
    }
}
fn dump(buf: &[u8]) {
    print!(" ");
    for b in buf {
        print!("{b:02x}")
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let args: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [n, cap, ptr, heap, fail, label_cap, label, len, nonce] = args[..] else {
            panic!()
        };
        let mut arena = Arena {
            next: heap,
            fail: fail as usize,
            blocks: vec![],
        };
        let mut input = [0; 56];
        for (chunk, field) in input
            .chunks_mut(8)
            .zip([label_cap, label, len, cap, ptr, n, nonce])
        {
            chunk.copy_from_slice(&field.to_le_bytes());
        }
        let messages: Vec<[u8; 32]> = (0..n.min(32))
            .map(|i| std::array::from_fn(|j| (i * 37 + j as u64 * 97) as u8))
            .collect();
        match encoder_input(&input, &messages, &mut arena) {
            Ok(slice) => print!(" encoder={:x}/{}", slice.address, slice.count),
            Err(TokenError::CapacityOverflow) => print!(" overflow"),
            Err(TokenError::Allocation { alignment, bytes }) => {
                print!(" error={alignment}/{bytes}")
            }
            Err(e) => panic!("{e:?}"),
        }
        for (_, block) in arena.blocks {
            dump(&block)
        }
        println!();
    }
}
