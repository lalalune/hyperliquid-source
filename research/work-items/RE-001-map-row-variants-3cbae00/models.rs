models! {
    m_56: Key, [u64;5];
    m_72: Key, ([u64;3], SmallMap<u64,(u64,Box<u64>)>);
    m_40: u64, (Option<Vec<[u64;3]>>, u64);
}

const _: () = {
    use std::mem::{offset_of, size_of};
    type Row = (u64, (Option<Vec<[u64; 3]>>, u64));
    assert!(size_of::<Key>() == 16);
    assert!(size_of::<(Key, [u64; 5])>() == 56);
    assert!(size_of::<(Key, ([u64; 3], SmallMap<u64, (u64, Box<u64>)>))>() == 72);
    assert!(size_of::<Row>() == 40 && offset_of!(Row, 1) == 8);
};
