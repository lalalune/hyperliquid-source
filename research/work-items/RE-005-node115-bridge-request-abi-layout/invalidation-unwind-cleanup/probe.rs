use node115_bridge_request_abi::invalidation::{
    array_token_with_unwind, CleanupStorage, TokenStorage,
};
use std::io::{self, BufRead};

struct Arena {
    next: u64,
    fail: usize,
    blocks: Vec<(u64, Vec<u8>)>,
}
impl TokenStorage for Arena {
    fn reserve(&mut self, n: u64) -> Option<u64> {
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
impl CleanupStorage for Arena {
    fn publish_length(&mut self, initialized: u64) {
        print!(" len={initialized}")
    }

    fn read_pointer(&self, addr: u64) -> u64 {
        let (base, data) = &self.blocks[0];
        let offset = (addr - base) as usize;
        u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let args: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [n, cap, ptr, heap, fail] = args[..] else {
            panic!()
        };
        let mut arena = Arena {
            next: heap,
            fail: fail as usize,
            blocks: vec![],
        };
        let mut input = [0; 24];
        for (slice, value) in input.chunks_mut(8).zip([cap, ptr, n]) {
            slice.copy_from_slice(&value.to_le_bytes())
        }
        let messages: Vec<[u8; 32]> = (0..n.min(32))
            .map(|i| std::array::from_fn(|j| (i * 37 + j as u64 * 97) as u8))
            .collect();
        let mut output = [0xa5; 40];
        let result = array_token_with_unwind(&input, &messages, &mut arena, &mut output);
        assert_eq!(output, [0xa5; 40]);
        println!(" {result:?}");
    }
}
