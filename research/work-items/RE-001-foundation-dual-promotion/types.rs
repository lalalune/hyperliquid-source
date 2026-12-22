#[repr(C)]
pub struct Value {
    time: u64,
    set: std::collections::BTreeSet<u8>,
    words: [u64; 3],
    flag: bool,
}

enum Inner<K> {
    Small(std::collections::VecDeque<(K,u32)>),
    Large(std::collections::BTreeMap<K,u32>),
}
#[repr(C)]
pub struct Record(Inner<u64>,Inner<[u64;4]>,[u64;12]);
const _: () = {
    assert!(std::mem::size_of::<(u64,Record)>() == 168);
    assert!(std::mem::size_of::<(u64,u32)>() == 16);
    assert!(std::mem::size_of::<([u64;4],u32)>() == 40);
};
