// MIT; tests run authored Rust only, never the captured executable.
#[path = "candidate.rs"]
mod implementation;
use implementation::evm_state_storage_key;
fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2],16).unwrap()).collect()
}
#[test]
fn all_frozen_storage_keys_and_neighbor_namespaces() {
    let mut count = 0;
    for line in include_str!("../RE-011-storage-read-115/key-vectors.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let address: [u8;20] = hex(f[1]).try_into().unwrap();
        let limbs: Vec<_> = f[2].split(',').map(|v| u64::from_str_radix(v,16).unwrap()).collect();
        let got = evm_state_storage_key(&address, limbs.try_into().unwrap());
        assert_eq!(got.as_slice(), hex(f[4]));
        assert_eq!(got.len(),54);
        for prefix in [b"Ea", b"Ec", b"sE"] {
            let mut wrong = got; wrong[..2].copy_from_slice(prefix);
            assert_ne!(got,wrong);
        }
        count+=1;
    }
    assert_eq!(count,258);
}
#[test]
fn nonuniform_address_and_limb_order() {
    let address = core::array::from_fn(|i| i as u8);
    let limbs = [0x0001020304050607,0x08090a0b0c0d0e0f,0x1011121314151617,0x18191a1b1c1d1e1f];
    let got=evm_state_storage_key(&address,limbs);
    assert_eq!(&got[..22], hex("4573000102030405060708090a0b0c0d0e0f10111213"));
    assert_eq!(&got[22..],hex("18191a1b1c1d1e1f101112131415161708090a0b0c0d0e0f0001020304050607"));
}
