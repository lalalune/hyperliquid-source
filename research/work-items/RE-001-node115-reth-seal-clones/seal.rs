use bytes::Bytes;
use once_cell::sync::OnceCell;
#[repr(C, align(16))]
pub struct Header {
    pub prefix: [u64; 8],
    pub extra: Bytes,
    pub rest: [u64; 84],
}
pub struct Sealed {
    pub header: Header,
    pub hash: OnceCell<[u8; 32]>,
}
extern "Rust" {
    fn hash_slow(header: &Header) -> [u8; 32];
}
#[no_mangle]
pub fn seal(header: Header) -> Sealed {
    let hash = unsafe { hash_slow(&header) };
    Sealed {
        header,
        hash: OnceCell::with_value(hash),
    }
}
