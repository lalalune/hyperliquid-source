//! Independently authored storage adapter candidate; MIT.
#[cfg(not(test))]
extern crate jem_shim;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

#[repr(C)]
pub struct SlotKey {
    pub limbs: [u64; 4],
    pub address: [u8; 20],
}

pub struct Prefix {
    pub bytes: Vec<u8>,
}

#[inline(never)]
pub fn encode_storage_key(prefix: &Prefix, key: &SlotKey) -> Vec<u8> {
    let owned_prefix = prefix.bytes.as_slice().to_vec();
    let mut suffix = [0u8; 52];
    suffix[..20].copy_from_slice(&key.address);
    for (chunk, limb) in suffix[20..].chunks_exact_mut(8).zip(key.limbs.iter().rev()) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    [owned_prefix, suffix.to_vec()].concat()
}

#[inline(never)]
pub fn concat_parts(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

fn main() {
    std::hint::black_box(encode_storage_key as fn(&Prefix, &SlotKey) -> Vec<u8>);
    std::hint::black_box(concat_parts as fn(&[Vec<u8>]) -> Vec<u8>);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    #[test]
    fn frozen_target_vectors_and_prefix_boundaries() {
        let text = include_str!("../RE-011-storage-read-115/key-vectors.tsv");
        let mut rows = 0;
        for line in text.lines().skip(1) {
            let f: Vec<_> = line.split('\t').collect();
            let limbs: Vec<_> = f[2]
                .split(',')
                .map(|s| u64::from_str_radix(s, 16).unwrap())
                .collect();
            let key = SlotKey {
                limbs: limbs.try_into().unwrap(),
                address: hex(f[1]).try_into().unwrap(),
            };
            let suffix = hex(f[3]);
            for length in [0, 1, 2, 20, 52, 255, 256, 4096] {
                let bytes: Vec<_> = (0..length).map(|i| (i % 256) as u8).collect();
                let p = Prefix { bytes };
                let got = encode_storage_key(&p, &key);
                assert_eq!(got.len(), length + 52);
                assert_eq!(&got[..length], p.bytes);
                assert_eq!(&got[length..], suffix);
            }
            let p = Prefix { bytes: hex("4573") };
            assert_eq!(encode_storage_key(&p, &key), hex(f[4]));
            rows += 1;
        }
        assert_eq!(rows, 258);
    }
    #[test]
    fn key_layout_and_nonuniform_address() {
        assert_eq!(std::mem::offset_of!(SlotKey, limbs), 0);
        assert_eq!(std::mem::offset_of!(SlotKey, address), 32);
        let key = SlotKey {
            limbs: [1, 2, 3, 4],
            address: core::array::from_fn(|i| i as u8),
        };
        let p = Prefix {
            bytes: vec![0, 255, 0],
        };
        let got = encode_storage_key(&p, &key);
        assert_eq!(&got[3..23], key.address);
        assert_eq!(
            &got[23..],
            hex("0000000000000004000000000000000300000000000000020000000000000001")
        );
    }
}
