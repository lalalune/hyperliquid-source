#[repr(u64)]
pub enum Tag { One, Two }
#[repr(C)]
pub struct Value {
    tag: Tag,
    prefix: [u64; 9],
    owned: String,
    suffix: [u64; 3],
}
const _: () = {
    assert!(std::mem::size_of::<(u64, Value)>() == 136);
    assert!(std::mem::offset_of!(Value, owned) == 80);
};
