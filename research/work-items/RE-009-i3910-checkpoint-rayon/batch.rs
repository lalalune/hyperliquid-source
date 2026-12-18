include!("allocator.rs");
use node115_abci::blake3::blake3_xof;
use rayon::prelude::*;
use record::Digest;
#[inline]
fn combine(mut left: Digest, right: Digest) -> Digest {
    left.count = sat(left.count, right.count);
    left.bytes = sat(left.bytes, right.bytes);
    for (x, y) in left
        .hash
        .chunks_exact_mut(2)
        .zip(right.hash.chunks_exact(2))
    {
        let a = u16::from_be_bytes([x[0], x[1]]);
        let b = u16::from_be_bytes([y[0], y[1]]);
        x.copy_from_slice(&a.wrapping_add(b).to_be_bytes());
    }
    left
}

// ABI models of buffered entries. Code holds the original (unpadded) bytes.
#[cfg(slot)]
#[repr(C)]
#[derive(Clone)]
pub struct Row {
    slot: [u64; 4],
    address: [u8; 20],
    value: [u64; 4],
}
#[cfg(account)]
#[repr(C)]
#[derive(Clone)]
pub struct Row {
    address: [u8; 20],
    balance: [u64; 4],
    nonce: u64,
    code_hash: [u8; 32],
}
#[cfg(contract)]
#[repr(C)]
#[derive(Clone)]
pub struct Row {
    hash: [u8; 32],
    code: std::sync::Arc<Vec<u8>>,
}

const _: () = {
    #[cfg(slot)]
    assert!(size_of::<Row>() == 88 && std::mem::offset_of!(Row, value) == 56);
    #[cfg(account)]
    assert!(size_of::<Row>() == 96 && std::mem::offset_of!(Row, balance) == 24);
    #[cfg(contract)]
    assert!(size_of::<Row>() == 40 && std::mem::offset_of!(Row, code) == 32);
    assert!(size_of::<Digest>() == 2064);
};
fn insert(k: &Row) -> Digest {
    #[cfg(slot)]
    let raw = {
        let mut raw = [0u8; 84];
        raw[..20].copy_from_slice(&k.address);
        for (x, y) in raw[20..]
            .chunks_exact_mut(8)
            .zip(k.slot.iter().rev().chain(k.value.iter().rev()))
        {
            x.copy_from_slice(&y.to_be_bytes())
        }
        raw
    };
    #[cfg(account)]
    let raw = {
        let mut raw = [0u8; 92];
        raw[..20].copy_from_slice(&k.address);
        for (x, y) in raw[20..52].chunks_exact_mut(8).zip(k.balance.iter().rev()) {
            x.copy_from_slice(&y.to_be_bytes())
        }
        raw[52..60].copy_from_slice(&k.nonce.to_be_bytes());
        raw[60..].copy_from_slice(&k.code_hash);
        raw
    };
    #[cfg(contract)]
    let raw = [k.hash.as_slice(), k.code.as_slice()].concat();
    let mut h = Digest {
        hash: [0; 2048],
        count: 1,
        bytes: raw.len() as u64,
    };
    blake3_xof(&raw, &mut h.hash);
    h
}
#[no_mangle]
pub fn fold(n: usize, init: &Digest, batch: &[Row]) -> Digest {
    Batch {
        n: &n,
        init,
        add: &insert,
        merge: &combine,
    }
    .apply(batch)
}
struct Batch<'a, F, G> {
    n: &'a usize,
    init: &'a Digest,
    merge: &'a G,
    add: &'a F,
}
impl<F, G> Batch<'_, F, G>
where
    F: Fn(&Row) -> Digest + Sync,
    G: Fn(Digest, Digest) -> Digest + Sync,
{
    #[inline(never)]
    fn apply(&self, batch: &[Row]) -> Digest {
        let Batch {
            n,
            init,
            add,
            merge,
        } = *self;
        let it = batch
            .par_iter()
            .with_min_len(*n >> 10)
            .fold(|| init.clone(), |a, b| merge(a, add(b)));
        let chunks: Vec<_> = it.collect();
        chunks.into_iter().fold(self.init.clone(), self.merge)
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> Digest {
        Digest {
            hash: [0; 2048],
            count: 0,
            bytes: 0,
        }
    }

    #[test]
    fn carries_and_end_lanes() {
        let mut a = empty();
        a.bytes = u64::MAX - 1;
        a.count = u64::MAX;
        a.hash[..2].copy_from_slice(&[255, 255]);
        a.hash[2047] = 255;
        let mut b = empty();
        b.count = 1;
        b.bytes = 1;
        b.hash[1] = 1;
        b.hash[2047] = 1;
        let c = combine(a, b);
        assert_eq!((c.count, c.bytes), (u64::MAX, u64::MAX));
        assert_eq!(&c.hash[..2046], &[0; 2046]);
        assert_eq!(&c.hash[2046..], &[1, 0]);
    }

    #[test]
    fn empty_single_and_split() {
        #[cfg(slot)]
        let row = Row {
            slot: [0; 4],
            address: [0; 20],
            value: [0; 4],
        };
        #[cfg(account)]
        let row = Row {
            address: [0; 20],
            balance: [0; 4],
            nonce: 0,
            code_hash: [0; 32],
        };
        #[cfg(contract)]
        let row = Row {
            hash: [0; 32],
            code: std::sync::Arc::new(Vec::new()),
        };
        let width = if cfg!(slot) {
            84
        } else if cfg!(account) {
            92
        } else {
            32
        };
        let mut expected = [0; 2048];
        blake3_xof(&vec![0; width], &mut expected);
        let single = fold(1_000_000, &empty(), std::slice::from_ref(&row));
        assert_eq!(single.hash, expected);
        assert_eq!((single.count, single.bytes), (1, width as u64));
        assert_eq!(fold(1023, &empty(), &[]).hash, [0; 2048]);
        let two = fold(1024, &empty(), &[row.clone(), row]);
        assert_eq!((two.count, two.bytes), (2, 2 * width as u64));
        assert_eq!(two.hash, combine(single.clone(), single).hash);
    }
}
