#![forbid(unsafe_code)]
//! RE-005 node #115 0x4de6040 (453 B) <L1Map<User, ValidatorState> as Decode>::decode and its out-of-line
//! Vec::dedup_by helper 0x5b2d7c0 (499 B). MIT.
//! Layout stand-ins: User is the 20-byte key at row +0 (the dedup helper compares 16 + 4 bytes there);
//! ValidatorState is a 72-byte !Drop stand-in so the row is 96 bytes, align 8 (field names unknown).
//! The row decoder (#115 0x542bfd0, passed as a function pointer to decode_vec_with 0x5826110) is an
//! out-of-line stand-in. The dedup closure keeps the later duplicate (swap, then remove), as 0x5b2d7c0 does.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod user {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
    pub struct User(pub [u8; 20]);
}

pub mod staking {
    #[derive(Clone, Debug)]
    pub struct ValidatorState {
        pub a: [u64; 9],
    }
}

pub mod l1_map {
    use std::collections::{BTreeMap, VecDeque};
    pub const SMALL_CAPACITY_THRESHOLD: usize = 64;
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    impl<K: Ord, V> From<Vec<(K, V)>> for L1Map<K, V> {
        fn from(mut rows: Vec<(K, V)>) -> Self {
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            rows.dedup_by(|a, b| {
                if a.0 == b.0 {
                    std::mem::swap(a, b);
                    true
                } else {
                    false
                }
            });
            Self::from_sorted_unique(rows)
        }
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn from_sorted_unique(rows: Vec<(K, V)>) -> Self {
            if rows.len() > SMALL_CAPACITY_THRESHOLD {
                Self::Large(rows.into_iter().collect())
            } else {
                let mut ring = VecDeque::from(rows);
                ring.shrink_to_fit();
                Self::Small(ring)
            }
        }
    }
}

pub mod codec {
    use super::l1_map::L1Map;
    use super::staking::ValidatorState;
    use super::user::User;
    use bincode_fork::*;

    #[inline(never)]
    pub fn decode_row<D: Decoder>(d: &mut D) -> Result<(User, ValidatorState), DecodeError> {
        let _ = std::hint::black_box(d.reader());
        Err(DecodeError::LimitExceeded)
    }

    impl Decode for L1Map<User, ValidatorState> {
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            Ok(Self::from(decode_vec_with(d, decode_row::<D>)?))
        }
    }

    #[inline(never)]
    pub fn decode_map<D: Decoder>(d: &mut D) -> Result<L1Map<User, ValidatorState>, DecodeError> {
        L1Map::decode(d)
    }
}

type Dec = bincode_fork::DecoderImpl<bincode_fork::SliceReader<'static>, bincode_fork::Configuration>;

fn main() {
    std::hint::black_box(codec::decode_map::<Dec> as fn(&mut Dec) -> _);
}
