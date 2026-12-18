use std::sync::Arc;

#[repr(C)]
pub struct Stored {
    prefix: [u64; 5],
    bytes: &'static [u8],
    extra: u64,
    length: usize,
}
pub struct Code(pub Arc<Stored>);
impl Code {
    #[inline]
    pub fn original(&self) -> &[u8] {
        &self.0.bytes[..self.0.length]
    }
}
#[no_mangle]
pub fn release(code: Code) { drop(code); }
