// Layout probes only. These types do not establish the nested JSON formats.
models! {
    m_40: [u8; 20], (u64, Option<[u8; 7]>);
    m_56: [u8; 20], ([u32; 3], Option<[u8; 23]>);
    m_41: [u8; 20], Option<Option<[u8; 20]>>;
    // Same sizes, different alignment or niche.
    m_156: u64, ([u8; 24], Option<[u8; 23]>);
    m_141: [u8; 20], Option<[u8; 20]>;
}

// These assertions also compile in the upstream pair crate. The 40-byte
// pair has four padding bytes between the key and the aligned value.
const _: () = {
    type Key = [u8; 20];
    type A = (u64, Option<[u8; 7]>);
    type B = ([u32; 3], Option<[u8; 23]>);
    type C = Option<Option<[u8; 20]>>;
    use std::mem::{offset_of, size_of};
    assert!(size_of::<(Key, A)>() == 40 && offset_of!((Key, A), 0) == 0);
    assert!(size_of::<(Key, B)>() == 56 && offset_of!((Key, B), 0) == 0);
    assert!(size_of::<(Key, C)>() == 41 && offset_of!((Key, C), 0) == 0);
    assert!(offset_of!((Key, A), 1) == 24 && offset_of!(A, 1) == 8);
    assert!(offset_of!((Key, B), 1) == 20 && offset_of!(B, 1) == 12);
    assert!(offset_of!((Key, C), 1) == 20);
};
