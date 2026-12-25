use node115_bridge_request_abi::invalidation::{
    encode, with_encoder_input, CleanupStorage, TokenStorage,
};
use std::io::{self, BufRead};

struct Arena {
    next: u64,
    blocks: Vec<(u64, Vec<u8>)>,
}
impl TokenStorage for Arena {
    fn reserve(&mut self, n: u64) -> Option<u64> {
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
        let [n, cap, ptr, heap, label_cap, label, len, nonce] = args[..] else {
            panic!()
        };
        let mut arena = Arena {
            next: heap,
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
        let abi = with_encoder_input(&input, &messages, &mut arena, |slice, store| {
            print!(" encoder={:x}/{}", slice.address, slice.count);
            let mut req = [0u8; 40];
            req[0] = 7;
            req[8..16].copy_from_slice(&store.blocks[0].1[88..96]);
            req[32..40].copy_from_slice(&store.blocks[0].1[64..72]);
            assert_eq!(store.read_pointer(slice.address + 16), label);
            assert_eq!(store.read_pointer(slice.address + 24), 21);
            let base = store.read_pointer(slice.address + 56);
            let mut payloads = Vec::new();
            for index in 0..n {
                let ptr = store.read_pointer(base + index * 40 + 16);
                let (_, data) = store.blocks.iter().find(|(p, _)| *p == ptr).unwrap();
                assert_eq!(data.len(), 32);
                payloads.extend_from_slice(data);
            }
            let mut out = vec![0; 192 + payloads.len()];
            assert_eq!(
                encode(&req, |_, _| Some(&payloads), &mut out),
                Ok(out.len())
            );
            out
        })
        .unwrap();
        dump(&abi);
        println!();
    }
}
impl CleanupStorage for Arena {
    fn publish_length(&mut self, _: u64) {
        unreachable!()
    }
    fn read_pointer(&self, addr: u64) -> u64 {
        let (base, data) = self.blocks.iter().rev().find(|(p, _)| *p <= addr).unwrap();
        let at = (addr - base) as usize;
        u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
    }
}
