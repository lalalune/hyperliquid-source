use node115_raw_hex_decoder::buffer::{array_buffer, ArrayBuffer, ItemFailure};

#[no_mangle]
pub fn sequence(
    items: &[Result<u8, u64>],
    out: &mut [u64; 4],
    shared: u64,
) -> Result<ArrayBuffer, ItemFailure> {
    array_buffer(items.iter().copied(), out, shared)
}
