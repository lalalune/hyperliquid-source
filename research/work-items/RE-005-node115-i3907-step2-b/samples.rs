// Wire observations from the actual optimized application. No target data enters this build.
use super::{black_box, go, m_callees::*, m_inner::InnerEnum3, m_outer::Enum6, *};
use std::io::{self, Write};

const PREFIX: &[u8] = &[0xd3, 0xe5, 0x17];

fn observe(out: &mut impl Write, spare: usize, encode: impl FnOnce(&mut Vecer) -> Res) {
    let mut inner = Vec::with_capacity(PREFIX.len() + spare);
    inner.extend_from_slice(PREFIX);
    let mut e = Vecer { config: [0; 2], writer: VecWriter { inner } };
    assert!(encode(&mut e).is_ok());
    let bytes = e.writer.inner;
    out.write_all(&bytes.capacity().to_le_bytes()).unwrap();
    out.write_all(&bytes.len().to_le_bytes()).unwrap();
    out.write_all(&bytes).unwrap();
}

#[inline(never)]
pub fn run() {
    let mut out = io::stdout().lock();
    let values = [0, 250, 251, 0xabcd, 0xffff, 0x10000, 0xffff_ffff,
                  1 << 32, 0x0123_4567_89ab_cdef, u64::MAX];
    for &v in &values {
        for big in [false, true] {
            for spare in 0..=10 {
                observe(&mut out, spare, |e| {
                    let order = if big { Endian::Big } else { Endian::Little };
                    varint_u64_ordered(&mut e.writer, black_box(order), black_box(v))
                });
            }
        }
    }
    for (i, &v) in values.iter().enumerate() {
        let x = Enum6::V1 { a: v as usize,
                            b: PairUsize(values[(i + 1) % 10] as usize, values[(i + 3) % 10] as usize) };
        for spare in 0..=28 {
            observe(&mut out, spare, |e| go(black_box(&x), e));
        }
    }
    for length in [250usize, 251] {
        let fields = [(250, 251), (0xffff, 0x10000), (0xffff_ffff, 1usize << 32)];
        let parts = std::array::from_fn(|i| Part {
            data: std::array::from_fn(|j| (37 * i + 13 * j + 5) as u8),
            first: fields[i].0,
            second: fields[i].1,
        });
        let x = Enum6::V0 {
            bytes: (0..length).map(|i| (3 * i + 9) as u8).collect(),
            round: 0x9876_5432_10fe_dcba,
            inner: InnerEnum3::V2(Box::new(ThreeChunks(parts))),
        };
        for spare in [0, 1, 2, 3, 4, 251, 252, 254, 255, 256, 261, 264, 265, 266, 269,
                      2313, 2314, 2316, 2317, 2325, 4372, 4373, 4387, 6431, 6432, 6433, 6434, 6435, 6436] {
            observe(&mut out, spare, |e| go(black_box(&x), e));
        }
    }
}
