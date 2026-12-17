models! {
    m_48: Composite, [u64; 2];
    m_104: Composite, ([u64; 5], SmallMap<u64, (u64, Box<u64>)>);
    m_148: ([u8; 20], u64), [u64; 2];
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(Composite, 0) == 0 && offset_of!(Composite, 1) == 8);
    assert!(size_of::<(Composite, [u64; 2])>() == 48);
    type Value = ([u64; 5], SmallMap<u64, (u64, Box<u64>)>);
    assert!(size_of::<(Composite, Value)>() == 104);
    assert!(offset_of!((Composite, Value), 1) + offset_of!(Value, 1) == 72);
};
