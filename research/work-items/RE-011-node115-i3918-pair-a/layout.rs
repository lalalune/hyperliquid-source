// MIT. Only the observed fields have semantic names.
type User = [u8; 20];

#[repr(C)]
pub struct Entry {
    prefix: [u64; 9],
    key: User,
    tail: [u8; 4],
}

#[repr(C)]
pub struct Index {
    reserved: usize,
    rows: *const Entry,
    len: usize,
    table: [usize; 4],
    seeds: [u64; 2],
}

const _: () = {
    assert!(size_of::<Entry>() == 96 && core::mem::offset_of!(Entry, key) == 72);
    assert!(core::mem::offset_of!(Index, seeds) == 56);
};
