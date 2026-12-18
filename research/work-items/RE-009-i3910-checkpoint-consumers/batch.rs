include!("allocator.rs");
#[cfg(test)]
use node115_abci::blake3::blake3_xof;
use rayon::prelude::*;
#[repr(C)]
#[derive(Clone)]
pub struct Digest {
    hash: [u8; 2048],
    count: u64,
    bytes: u64,
}
#[inline(always)]
fn combine(mut left: Digest, right: Digest) -> Digest {
    left.count = sat(right.count, left.count);
    left.bytes = sat(left.bytes, right.bytes);
    let lanes = &right;
    for (x, y) in left
        .hash
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(lanes.hash.as_chunks::<2>().0)
    {
        *x = u16::from_be_bytes(*x)
            .wrapping_add(u16::from_be_bytes(*y))
            .to_be_bytes();
    }
    left
}

#[inline(always)]
fn sat(a: u64, b: u64) -> u64 {
    let (s, of) = a.overflowing_add(b);
    if of {
        a.saturating_add(b)
    } else {
        s
    }
}

#[cfg(slot)]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Key {
    slot: [u64; 4],
    address: [u8; 20],
}
#[cfg(slot)]
type Value = [u64; 4];
#[cfg(account)]
type Key = [u8; 20];
#[cfg(account)]
#[repr(C)]
#[derive(Clone)]
pub struct Value {
    balance: [u64; 4],
    code_hash: [u8; 32],
    nonce: u64,
}
#[cfg(contract)]
type Key = [u8; 32];
#[cfg(contract)]
type Value = std::sync::Arc<Stored>;
// Original length excludes trailing analysis bytes (ABCI bytecode probe).
#[cfg(contract)]
#[repr(C)]
pub struct Stored {
    prefix: [u64; 5],
    bytes: &'static [u8],
    extra: u64,
    length: usize,
}
#[repr(C)]
#[derive(Clone)]
pub struct Row {
    key: Key,
    value: Value,
}
#[repr(C)]
struct Pair<'a> {
    key: Key,
    value: &'a Value,
}
const _: () = {
    assert!(size_of::<Digest>() == 2064);
    #[cfg(slot)]
    assert!(size_of::<Row>() == 88 && std::mem::offset_of!(Row, value) == 56);
    #[cfg(account)]
    assert!(size_of::<Row>() == 96 && std::mem::offset_of!(Row, value) == 24);
    #[cfg(contract)]
    assert!(size_of::<Row>() == 40 && std::mem::offset_of!(Row, value) == 32);
};

#[cfg(account)]
#[inline(never)]
fn encode(key: &Key, value: &Value) -> Vec<u8> {
    let address = key.to_vec();
    let mut bytes = [0; 72];
    for (x, y) in bytes[..32]
        .chunks_exact_mut(8)
        .zip(value.balance.iter().rev())
    {
        x.copy_from_slice(&y.to_be_bytes())
    }
    bytes[32..40].copy_from_slice(&value.nonce.to_be_bytes());
    bytes[40..].copy_from_slice(&value.code_hash);
    [address, bytes.to_vec()].concat()
}
#[cfg(contract)]
#[inline(never)]
fn encode(key: &Key, value: &Value) -> Vec<u8> {
    [key.to_vec(), value.bytes[..value.length].to_vec()].concat()
}
#[cfg(slot)]
#[inline(never)]
fn encode(key: &Key, value: &Value) -> Vec<u8> {
    let mut bytes = [0; 52];
    bytes[..20].copy_from_slice(&key.address);
    for (x, y) in bytes[20..].chunks_exact_mut(8).zip(key.slot.iter().rev()) {
        x.copy_from_slice(&y.to_be_bytes())
    }
    [bytes.to_vec(), slot_value(value)].concat()
}
#[cfg(slot)]
#[inline(never)]
fn slot_value(v: &Value) -> Vec<u8> {
    // All four u64 limbs are initialized and contiguous.
    let mut bytes = unsafe { std::slice::from_raw_parts(v.as_ptr().cast::<u8>(), 32) }.to_vec();
    bytes.reverse();
    bytes
}
#[no_mangle]
pub fn many(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}
#[no_mangle]
pub fn fold(n: usize, init: &Digest, batch: &[Row]) -> Digest {
    Batch {
        n: &n,
        init,
        merge: &combine,
        add: &step,
    }
    .apply(batch)
}
struct Batch<'a, T, F, G> {
    n: &'a usize,
    init: &'a T,
    merge: &'a G,
    add: &'a F,
}
impl<T: Clone + Send + Sync, F, G> Batch<'_, T, F, G>
where
    F: Fn(T, &Row, &G) -> T + Sync,
    G: Fn(T, T) -> T + Sync,
{
    #[inline(never)]
    fn apply(&self, batch: &[Row]) -> T {
        let Batch {
            n,
            init,
            add,
            merge,
        } = *self;
        let min = *n >> 10;
        let chunks = {
            let mut v = Vec::new();
            v.par_extend(
                batch
                    .par_iter()
                    .with_min_len(min)
                    .fold(|| init.clone(), |a, b| add(a, b, merge)),
            );
            v
        };
        chunks.into_iter().fold(init.clone(), merge)
    }
}

use std::mem::MaybeUninit;
#[inline(never)]
fn expand_into(dst: &mut MaybeUninit<[u8; 2048]>, raw: Vec<u8>) {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&raw);
    let mut output = [0; 2048];
    hasher.finalize_xof().fill(&mut output);
    dst.write(output);
}
// Initialize the two merge operands in place, completing the fallible
// expansion before moving the accumulator.
#[inline(always)]
fn step<G: Fn(Digest, Digest) -> Digest>(a: Digest, k: &Row, merge: &G) -> Digest {
    let raw = element(&Pair {
        key: k.key,
        value: &k.value,
    });
    let mut pair = (MaybeUninit::uninit(), MaybeUninit::<Digest>::uninit());

    let bytes = raw.len() as u64;
    let dst = pair.1.as_mut_ptr();
    // SAFETY: the second slot is exclusive, aligned and live. Form only raw
    // field pointers until each field is initialized. expand_into initializes
    // the entire array on success. Unwinding skips both assume_init calls.
    unsafe {
        expand_into(&mut *(&raw mut (*dst).hash).cast(), raw);
        (&raw mut (*dst).count).write(1);
        (&raw mut (*dst).bytes).write(bytes);
        pair.0.write(a);
        merge(pair.0.assume_init(), pair.1.assume_init())
    }
}
#[inline(always)]
fn element(p: &Pair<'_>) -> Vec<u8> {
    encode(&p.key, p.value)
}
// Retain the two-argument ABI even for a single-word handle.
#[no_mangle]
pub static ENCODE: fn(&Key, &Value) -> Vec<u8> = encode;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inputs() {
        #[cfg(slot)]
        let (row, mut raw) = (
            Row {
                key: Key {
                    address: [1; 20],
                    slot: [1, 2, 3, 4],
                },
                value: [5, 6, 7, 8],
            },
            vec![1; 20],
        );
        #[cfg(slot)]
        for i in [4u64, 3, 2, 1, 8, 7, 6, 5] {
            raw.extend(i.to_be_bytes())
        }
        #[cfg(account)]
        let (row, mut raw) = (
            Row {
                key: [2; 20],
                value: Value {
                    balance: [5, 6, 7, 8],
                    nonce: 9,
                    code_hash: [17; 32],
                },
            },
            vec![2; 20],
        );
        #[cfg(account)]
        {
            for i in [8u64, 7, 6, 5, 9] {
                raw.extend(i.to_be_bytes())
            }
            raw.extend([17; 32]);
        }
        #[cfg(contract)]
        let (row, raw) = (
            Row {
                key: [3; 32],
                value: std::sync::Arc::new(Stored {
                    prefix: [0; 5],
                    bytes: &[0x7f, 0, 0],
                    extra: 0,
                    length: 1,
                }),
            },
            [&[3; 32][..], &[0x7f]].concat(),
        );
        assert_eq!(
            element(&Pair {
                key: row.key,
                value: &row.value
            }),
            raw
        );
        let zero = Digest {
            hash: [0; 2048],
            count: 0,
            bytes: 0,
        };
        let mut h = [0; 2048];
        blake3_xof(&raw, &mut h);
        for n in [0, 1, 2, 7] {
            let d = fold(1024, &zero, &vec![row.clone(); n]);
            assert_eq!((d.count, d.bytes), (n as u64, (n * raw.len()) as u64));
            for (out, x) in d.hash.chunks_exact(2).zip(h.chunks_exact(2)) {
                assert_eq!(
                    out,
                    u16::from_be_bytes([x[0], x[1]])
                        .wrapping_mul(n as u16)
                        .to_be_bytes()
                );
            }
        }
    }
    #[test]
    fn carries() {
        for (i, j) in [(u64::MAX, 0), (u64::MAX - 1, 1), (u64::MAX, 1), (6, 7)] {
            let a = Digest {
                hash: [255; 2048],
                count: i,
                bytes: j,
            };
            let b = Digest {
                hash: [1; 2048],
                count: j,
                bytes: i,
            };
            let c = combine(a, b);
            assert_eq!(
                (c.count, c.bytes),
                (i.saturating_add(j), j.saturating_add(i))
            );
            assert!(c.hash.chunks_exact(2).all(|v| v == [1, 0]));
        }
    }
}

#[cfg(all(test, contract))]
#[test]
#[should_panic]
fn bad_original_length() {
    let code = std::sync::Arc::new(Stored {
        prefix: [0; 5],
        bytes: &[],
        extra: 0,
        length: 1,
    });
    encode(&[0; 32], &code);
}
