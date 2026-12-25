#[repr(C)]
pub struct Value {
    time: u64,
    set: std::collections::BTreeSet<u8>,
    words: [u64; 3],
    flag: bool,
}

enum Inner<K,V> {
    Small(std::collections::VecDeque<(K,V)>),
    Large(std::collections::BTreeMap<K,V>),
}
#[repr(C)]
pub struct Record(Inner<u64,u64>,Inner<u64,[u64;4]>,[u64;12]);
const _: () = {
    assert!(std::mem::size_of::<(u64,Record)>() == 168);
    assert!(std::mem::size_of::<(u64,u64)>() == 16);
    assert!(std::mem::size_of::<(u64,[u64;4])>() == 40);
};
