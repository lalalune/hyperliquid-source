//! Dynamic table prefixes used by the #115 height and 32-byte key paths.
//! The prefix is already encoded. The builders add no length or separator.
pub struct TablePrefix(pub Vec<u8>);

impl TablePrefix {
    /// First stage of 0x57c48f0, also used directly at 0x51eb2a3.
    #[inline(never)]
    pub fn base(&self) -> Vec<u8> {
        [self.0.clone(), Vec::new()].concat()
    }

    /// First stage of 0x57c4870, also used directly at 0x51eb941 and 0x51ebee1.
    #[inline(never)]
    pub fn with_hash(&self, key: &[u8; 32]) -> Vec<u8> {
        [self.0.as_slice().to_vec(), key.to_vec()].concat()
    }

    pub fn height_key(&self, height: u64) -> Vec<u8> {
        [self.base(), height.to_be_bytes().to_vec()].concat()
    }

    pub fn hash_key(&self, key: &[u8; 32]) -> Vec<u8> {
        [self.with_hash(key), Vec::new()].concat()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn height_is_an_ordered_eight_byte_suffix() {
        for bytes in [vec![], vec![0, 0xff, 0], vec![7; 257]] {
            let prefix = TablePrefix(bytes.clone());
            assert_eq!(prefix.base(), bytes);
            let mut last = None;
            for height in [0, 1, 255, 256, 1 << 63, u64::MAX] {
                let key = prefix.height_key(height);
                assert!(last.as_ref().is_none_or(|old| old < &key));
                assert_eq!(&key[..bytes.len()], bytes);
                assert_eq!(&key[bytes.len()..], height.to_be_bytes());
                last = Some(key);
            }
        }
        assert_eq!(
            TablePrefix(vec![9]).height_key(0x0102030405060708),
            [9, 1, 2, 3, 4, 5, 6, 7, 8]
        );
    }

    #[test]
    fn arbitrary_hash_bytes_remain_in_order_and_owned() {
        let hash = std::array::from_fn(|i| (i * 7) as u8);
        let mut prefix = TablePrefix(vec![0xff, 0]);
        let key = prefix.hash_key(&hash);
        assert_eq!(prefix.with_hash(&hash), key);
        prefix.0.clear();
        assert_eq!(&key[..2], &[0xff, 0]);
        assert_eq!(&key[2..], hash);
        assert_eq!(prefix.hash_key(&hash), hash);
    }
}
