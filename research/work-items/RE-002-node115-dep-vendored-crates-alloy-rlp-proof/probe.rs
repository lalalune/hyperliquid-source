use alloy_rlp::{BufMut, Header};

extern "Rust" {
    fn fields_len(tx: &u8) -> usize;
    fn fields(tx: &u8, out: &mut dyn BufMut);
}

#[no_mangle]
pub unsafe fn typed(tx: &u8) -> Vec<u8> {
    let header = || Header { list: true, payload_length: fields_len(tx) };
    let mut out = Vec::with_capacity(header().length_with_payload() + 1);
    out.put_u8(4);
    header().encode(&mut out);
    fields(tx, &mut out);
    out
}
