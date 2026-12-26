use crate::UserAddress;

/// SipHash-1-3 seeds of one volume table. The three #115 lookups load
/// these separately for each table, only on the multi-row path.
#[derive(Clone, Copy)]
pub struct VolumeHash(u64, u64);

fn mix([a, b, c, d]: &mut [u64; 4]) {
    *a = a.wrapping_add(*b);
    *c = c.wrapping_add(*d);
    *b = b.rotate_left(13) ^ *a;
    *d = d.rotate_left(16) ^ *c;
    *a = a.rotate_left(32).wrapping_add(*d);
    *c = c.wrapping_add(*b);
    *b = b.rotate_left(17) ^ *c;
    *d = d.rotate_left(21) ^ *a;
    *c = c.rotate_left(32);
}

impl VolumeHash {
    pub fn from_table(header: &[u8; 72]) -> Self {
        Self(
            u64::from_le_bytes(header[56..64].try_into().unwrap()),
            u64::from_le_bytes(header[64..72].try_into().unwrap()),
        )
    }

    /// 0x4717440 writes the raw address once, without a slice length prefix.
    pub fn address(self, key: &UserAddress) -> u64 {
        let tail = u32::from_le_bytes(key[16..].try_into().unwrap()) as u64;
        self.hash_words([
            u64::from_le_bytes(key[..8].try_into().unwrap()),
            u64::from_le_bytes(key[8..16].try_into().unwrap()),
            tail | (20 << 56),
        ])
    }

    /// The scale-table key is a single eight-byte asset (0x4717327..0x471733b).
    pub(super) fn asset(self, asset: u64) -> u64 {
        self.hash_words([asset, 8 << 56])
    }

    fn hash_words<const N: usize>(self, words: [u64; N]) -> u64 {
        let mut state = [
            self.0 ^ 0x736f6d6570736575,
            self.1 ^ 0x646f72616e646f6d,
            self.0 ^ 0x6c7967656e657261,
            self.1 ^ 0x7465646279746573,
        ];
        for word in words {
            state[3] ^= word;
            mix(&mut state);
            state[0] ^= word;
        }
        state[2] ^= 255;
        for _ in 0..3 {
            mix(&mut state);
        }
        state.into_iter().fold(0, |x, y| x ^ y)
    }
}
