//! First signed output of #115 0x3beb980 with tagged rows included and mode 1.
use crate::{
    UserAddress,
    lifecycle::{FeeLifecycleError, approve_builder_fee_capped},
    tiers::BuilderFeeRegistry,
    vlm::VolumeMap,
};

/// A DEX and its resolved +0x60 map from one coherent snapshot.
/// All selected allocations must be valid. Addresses are snapshot identifiers.
pub struct PerpSummary<'a, 'storage> {
    pub dex: &'a [u8; 0x510],
    pub users: &'a VolumeMap<'a, 152>,
    pub resolve: &'a dyn Fn(u64) -> Option<&'storage [u8]>,
}

fn word(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
}

impl PerpSummary<'_, '_> {
    /// Signed projection only. Other accumulators and overflow logging are omitted.
    /// Invalid backing, out-of-bounds indices and arithmetic traps panic.
    pub fn amount(&self, key: &UserAddress) -> i64 {
        let Some(row) = self.users.lookup(key) else {
            // 0x44e9f40 initializes an empty collection and zero at +0x48.
            return 0;
        };
        let mut total = word(row, 0x48) as i64;
        let capacity = word(row, 0);
        let address = word(row, 8);
        let head = word(row, 16);
        let len = word(row, 24) as usize;
        if len == 0 || (capacity == 1 << 63 && address == 0) {
            return total;
        }
        let mut add = |key: u64, value: &[u8]| {
            let index = key % 10_000;
            assert!(index < word(self.dex, 0x158));
            let amounts = (self.resolve)(word(self.dex, 0x150)).expect("missing DEX amounts");
            let price = i64::try_from(word(amounts, 96 * index as usize + 32)).unwrap();
            let product = price.checked_mul(word(value, 16) as i64).unwrap();
            // Mode 1 divides the magnitude even though this caller ignores the quotient.
            assert_ne!(&value[4..8], &[0; 4]);
            let delta = if value[..4] == 1u32.to_le_bytes() {
                product.saturating_add(word(value, 8) as i64)
            } else {
                product
            };
            total = total.saturating_add(delta);
        };
        if capacity == 1 << 63 {
            let mut remaining = len;
            self.walk(address, head, &mut remaining, &mut add);
            assert_eq!(remaining, 0);
        } else {
            let ring = (self.resolve)(address).expect("missing position ring");
            let slots = &ring.as_chunks::<72>().0[..capacity as usize];
            assert!(len <= slots.len());
            let start = if head >= capacity {
                head - capacity
            } else {
                head
            } as usize;
            let (prefix, suffix) = slots.split_at(start);
            for slot in suffix.iter().chain(prefix).take(len) {
                add(word(slot, 0), &slot[8..]);
            }
        }
        total
    }

    // In-order equivalent of the 0x37c5ba0 cursor for valid immutable trees.
    fn walk(&self, address: u64, height: u64, left: &mut usize, add: &mut impl FnMut(u64, &[u8])) {
        assert!(height < 64);
        let node = (self.resolve)(address).expect("missing position node");
        let n = u16::from_le_bytes([node[0x322], node[0x323]]) as usize;
        assert!(n <= 11);
        for i in 0..=n {
            if *left == 0 {
                break;
            }
            if height != 0 {
                self.walk(word(node, 0x328 + i * 8), height - 1, left, add);
            }
            if i < n && *left != 0 {
                add(word(node, 0x2c8 + i * 8), &node[64 * i..64 * (i + 1)]);
                *left -= 1;
            }
        }
    }
}

impl BuilderFeeRegistry {
    /// #115 0x55f43a0. Supply the first DEX for nonzero validated decimal rates.
    /// Removal needs no DEX. A missing DEX on the nonzero path panics.
    pub fn approve_with_balance(
        &mut self,
        user: UserAddress,
        builder: UserAddress,
        rate: f64,
        first_dex: Option<&PerpSummary<'_, '_>>,
    ) -> Result<(), FeeLifecycleError> {
        if rate != 0.0 && first_dex.expect("missing first DEX").amount(&builder) < 100_000_000 {
            return Err(FeeLifecycleError::InsufficientBuilderBalance);
        }
        approve_builder_fee_capped(self, user, builder, rate)
    }
}
