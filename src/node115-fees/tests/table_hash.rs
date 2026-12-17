use node115_fees::vlm::VolumeHash;
use std::hash::{DefaultHasher, Hasher};

#[test]
fn all_input_bits() {
    for i in 0..=289 {
        let mut bytes = [0u8; 36];
        if i < 288 {
            bytes[i / 8] = 1 << (i % 8);
        } else if i == 289 {
            bytes.fill(255);
        }
        let mut header = [0xa5; 72];
        header[56..].copy_from_slice(&bytes[..16]);
        let key = bytes[16..].try_into().unwrap();
        let got = VolumeHash::from_table(&header).address(&key);
        if bytes[..16] == [0; 16] {
            let mut oracle = DefaultHasher::new();
            oracle.write(&key);
            assert_eq!(got, oracle.finish());
        }
        println!("volume_hash {i} {got:016x}");
    }
}
