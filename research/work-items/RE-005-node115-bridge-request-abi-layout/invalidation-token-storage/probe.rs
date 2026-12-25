use node115_bridge_request_abi::invalidation::{array_token, TokenError, TokenStorage};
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
        match array_token(&input, &messages, &mut arena, &mut output) {
            Ok(()) => {
                let mut req = [0; 40];
                req[0] = 7;
                req[16..].copy_from_slice(&input);
                let mut abi = vec![0; 192 + 32 * n as usize];
                let len = node115_bridge_request_abi::invalidation::encode(
                    &req,
                    |_, _| Some(messages.as_flattened()),
                    &mut abi,
                )
                .unwrap();
                assert_eq!(len, abi.len());
                assert_eq!(&abi[184..192], &n.to_be_bytes());
                let payloads = arena.blocks.iter().skip(1).flat_map(|(_, b)| b.iter());
                assert!(payloads.eq(abi[192..].iter()));
                print!(" ok")
            }
            Err(TokenError::CapacityOverflow) => print!(" overflow"),
            Err(TokenError::Allocation { alignment, bytes }) => {
                print!(" error={alignment}/{bytes}")
            }
            Err(e) => panic!("{e:?}"),
        }
        dump(&output);
        for (_, block) in arena.blocks {
            dump(&block)
        }
        println!();
    }
}
