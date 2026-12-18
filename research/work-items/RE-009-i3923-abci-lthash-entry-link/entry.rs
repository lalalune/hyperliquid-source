unsafe fn slot_entry(k: &Key, v: &Slot) -> Vec<u8> {
    let mut bytes = [0; 52];
    // Address occupies 20 bytes at +32 in the 56-byte key.
    bytes[..20].copy_from_slice(&k[4..].as_bytes()[..20]);
    for (chunk, limb) in bytes[20..].chunks_exact_mut(8).zip(k[..4].iter().rev()) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    [bytes.to_vec(), slot_value(v)].concat()
}

#[inline(never)]
fn slot_value(v: &Slot) -> Vec<u8> {
    let mut bytes = v.as_bytes().to_vec();
    bytes.reverse();
    bytes
}

trait NativeBytes {
    fn as_bytes(&self) -> &[u8];
}
impl NativeBytes for [u64] {
    fn as_bytes(&self) -> &[u8] {
        // u64 has no padding, and the returned slice borrows the same storage.
        unsafe { std::slice::from_raw_parts(self.as_ptr().cast(), std::mem::size_of_val(self)) }
    }
}

#[no_mangle]
pub fn many(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

fn main() {
    std::hint::black_box([
        account_entry as *const (),
        change as *const (),
        remove_account as *const (),
        slot_entry as *const (),
        update as *const (),
        remove_slot as *const (),
        remove_batch as *const (),
        many as *const (),
    ]);
}
