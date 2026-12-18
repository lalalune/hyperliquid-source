use alloy_primitives::{b256, B256, U256};

fn empty_hash(h: &B256) -> bool {
    *h == b256!("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    value == &T::default()
}

#[derive(Serialize)]
pub struct CompactAccount {
    #[serde(skip_serializing_if = "is_default")]
    b: U256,
    #[serde(skip_serializing_if = "is_default")]
    n: u64,
    #[serde(skip_serializing_if = "empty_hash")]
    c: B256,
}

const _: () = {
    assert!(std::mem::size_of::<CompactAccount>() == 72);
    assert!(std::mem::offset_of!(CompactAccount, b) == 0);
    assert!(std::mem::offset_of!(CompactAccount, c) == 32);
    assert!(std::mem::offset_of!(CompactAccount, n) == 64);
};
