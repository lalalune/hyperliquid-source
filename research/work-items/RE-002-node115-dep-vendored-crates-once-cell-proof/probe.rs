use once_cell::sync::OnceCell;

pub struct Header(pub u64);

extern "Rust" {
    fn hash_slow(header: &Header) -> [u8; 32];
}

pub fn cached<'a>(cell: &'a OnceCell<[u8; 32]>, header: &Header) -> &'a [u8; 32] {
    cell.get_or_init(|| unsafe { hash_slow(header) })
}
