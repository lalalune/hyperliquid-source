use node115_vault_weight_update::amount::{ThirdIndex, ThirdValue};
use std::collections::VecDeque;
use std::sync::LazyLock;

static EMPTY: LazyLock<ThirdValue> = LazyLock::new(ThirdValue::default);

/// Partial view up to the third address index. Earlier fields are opaque.
#[repr(C)]
pub struct ThirdContext {
    pub header: [u64; 17],
    pub addresses: ThirdIndex,
}

#[inline(never)]
fn find_address(ring: &VecDeque<([u8; 20], ThirdValue)>, key: &[u8; 20]) -> Result<usize, usize> {
    ring.binary_search_by(|entry| entry.0.cmp(key))
}
impl ThirdContext {
    #[inline(never)]
    pub fn amount_by_address(&self, key: &[u8; 20]) -> &ThirdValue {
        let found = match &self.addresses {
            ThirdIndex::Tree(tree) => tree.get(key),
            ThirdIndex::Ring(ring) => find_address(ring, key)
                .ok()
                .and_then(|index| ring.get(index))
                .map(|entry| &entry.1),
        };
        // Force the shared fallback even when the first lookup hits.
        found.map_or(&*EMPTY, |value| value)
    }
}

#[test]
fn hit_then_wrapped_miss_uses_one_shared_default() {
    use std::{collections::BTreeMap, mem::offset_of, ptr};
    assert_eq!(offset_of!(ThirdContext, addresses), 0x88);
    let mut ring = VecDeque::with_capacity(4);
    let value = |i| ThirdValue {
        field_20: i,
        ..ThirdValue::default()
    };
    for key in 0..4 {
        ring.push_back(([key; 20], value(key as u64)));
    }
    ring.pop_front();
    ring.push_back(([4; 20], value(4)));
    assert!(!ring.as_slices().1.is_empty());
    let ctx = ThirdContext {
        header: [0; 17],
        addresses: ThirdIndex::Ring(ring),
    };
    assert!(LazyLock::get(&EMPTY).is_none());
    assert_eq!(ctx.amount_by_address(&[4; 20]).field_20, 4);
    let fallback = LazyLock::get(&EMPTY).unwrap();
    assert!(ptr::eq(ctx.amount_by_address(&[0; 20]), fallback));
    let tree = ThirdContext {
        header: [0; 17],
        addresses: ThirdIndex::Tree(BTreeMap::from([([9; 20], value(9))])),
    };
    assert_eq!(tree.amount_by_address(&[9; 20]).field_20, 9);
    assert!(ptr::eq(tree.amount_by_address(&[8; 20]), fallback));
}
