use std::hint::black_box;
use std::time::Instant;

pub trait Enc {
    fn enc(&self, out: &mut Vec<u8>);
}

/// Stand-in for the transport writer encode wrapper (0x5861530): sret Vec, value, mode, unused word.
pub fn encode<E: Enc>(value: &E, blocking: bool, word: u32) -> Vec<u8> {
    let start = Instant::now();
    let mut out = Vec::new();
    if blocking {
        black_box(word);
    }
    value.enc(&mut out);
    black_box(start.elapsed());
    out
}
