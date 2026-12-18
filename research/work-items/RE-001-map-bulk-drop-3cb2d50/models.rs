models! {
    m_104: [u8; 20], (SmallMap<u64, u64>, SmallMap<u64, u64>, [u64; 2]);
    m_112: [u8; 20], (SmallMap<u64, u64>, SmallMap<u64, u64>, [u64; 3]);
    m_208: [u8; 20], (SmallMap<u64, u64>, SmallMap<u64, u64>, [u64; 15]);
    m_168: u64, (SmallMap<u64, u64>, SmallMap<u64, u64>, [u64; 12]);
    m_40: (u32, u32, u32), String;
}

const _: () = {
    use std::mem::size_of;
    type Map = SmallMap<u64, u64>;
    assert!(size_of::<([u8; 20], (Map, Map, [u64; 2]))>() == 104);
    assert!(size_of::<([u8; 20], (Map, Map, [u64; 3]))>() == 112);
    assert!(size_of::<([u8; 20], (Map, Map, [u64; 15]))>() == 208);
    assert!(size_of::<(u64, (Map, Map, [u64; 12]))>() == 168);
    assert!(size_of::<((u32, u32, u32), String)>() == 40);
};
