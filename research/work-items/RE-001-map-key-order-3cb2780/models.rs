models! {
    m_64: Limbs, [u64; 4];
    m_164: [u64; 4], [u64; 4];
    m_104: Composite, (SmallMap<[u64;4], (SmallMap<u64,[u64;3]>, [u64;4])>, [u64;5]);
    m_32: Tag, BTreeMap<u64,u64>;
}

const _: () = {
    use std::mem::{offset_of, size_of};
    type Value = (
        SmallMap<[u64; 4], (SmallMap<u64, [u64; 3]>, [u64; 4])>,
        [u64; 5],
    );
    assert!(size_of::<(Limbs, [u64; 4])>() == 64);
    assert!(size_of::<(Tag, BTreeMap<u64, u64>)>() == 32);
    assert!(size_of::<(Composite, Value)>() == 104);
    assert!(offset_of!((Composite, Value), 1) + offset_of!(Value, 0) == 32);
};
