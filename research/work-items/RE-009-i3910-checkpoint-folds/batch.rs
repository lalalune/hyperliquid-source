include!("allocator.rs");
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
    let lanes = right;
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
    nonce: u64,
    code_hash: [u8; 32],
}
#[cfg(contract)]
type Key = [u8; 32];
#[cfg(contract)]
type Value = std::sync::Arc<Vec<u8>>;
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
fn element(k: &Pair<'_>) -> Vec<u8> {
    let mut bytes = [0; 72];
    for (x, y) in bytes[..32]
        .chunks_exact_mut(8)
        .zip(k.value.balance.iter().rev())
    {
        x.copy_from_slice(&y.to_be_bytes())
    }
    bytes[32..40].copy_from_slice(&k.value.nonce.to_be_bytes());
    bytes[40..].copy_from_slice(&k.value.code_hash);
    [k.key.to_vec(), bytes.to_vec()].concat()
}
#[cfg(contract)]
#[inline(never)]
fn element(k: &Pair<'_>) -> Vec<u8> {
    [k.key.to_vec(), k.value.as_slice().to_vec()].concat()
}
#[cfg(slot)]
#[inline(never)]
fn element(k: &Pair<'_>) -> Vec<u8> {
    let mut key = [0; 52];
    key[..20].copy_from_slice(&k.key.address);
    for (x, y) in key[20..].chunks_exact_mut(8).zip(k.key.slot.iter().rev()) {
        x.copy_from_slice(&y.to_be_bytes())
    }
    let mut v = Vec::with_capacity(32);
    for word in k.value.iter().rev() {
        v.extend_from_slice(&word.to_be_bytes());
    }
    [key.to_vec(), v].concat()
}
#[inline(never)]
fn expand(raw: Vec<u8>) -> [u8; 2048] {
    let mut h = [0; 2048];
    blake3_xof(&raw, &mut h);
    h
}
#[inline(always)]
fn insert(k: &Row) -> Digest {
    let raw = element(&Pair {
        key: k.key,
        value: &k.value,
    });
    let bytes = raw.len() as u64;
    Digest {
        hash: expand(raw),
        count: 1,
        bytes,
    }
}
#[no_mangle]
pub fn fold(n: usize, init: &Digest, batch: &[Row]) -> Digest {
    Batch {
        n: &n,
        init,
        merge: &combine,
        add: &insert,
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
    F: Fn(&Row) -> T + Sync,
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
                    .fold(|| init.clone(), |a, b| merge(a, add(b))),
            );
            v
        };
        chunks.into_iter().fold(init.clone(), merge)
    }
}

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
                value: std::sync::Arc::new(vec![0x7f]),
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
