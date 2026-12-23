#[repr(u16)]
pub enum Error {
    Text(String) = 0x10,
    Bytes(Vec<u8>) = 0x86,
    Wide([u128; 6]) = 0x20,
}

#[inline(never)]
fn bytes_err(b: &[u8]) -> Error {
    Error::Bytes(b.to_vec())
}

#[inline(never)]
pub fn decode(b: &[u8]) -> Result<[u8; 20], Error> {
    if b.len() == 20 {
        let mut a = [0u8; 20];
        a.copy_from_slice(b);
        Ok(a)
    } else if b.len() > 3 {
        Err(bytes_err(b))
    } else {
        Err(Error::Text(String::new()))
    }
}
