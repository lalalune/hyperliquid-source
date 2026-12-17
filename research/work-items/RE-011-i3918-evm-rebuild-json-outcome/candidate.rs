// Independently authored MIT recovery of #115 VA 0x5af5b00.
// Only valid tags 0..3 and valid buffer descriptors are admitted.
#[repr(C)]
pub struct Buffer { pub capacity: usize, pub data: *mut u8, pub length: usize }
#[repr(C)]
pub struct Serializer { pub output: *mut Buffer }
#[repr(C)]
pub struct Outcome { pub tag: u64, pub gas: u64, pub bytes: [u64; 4] }
#[repr(C)]
pub struct Compound { pub state: u8, pub variant: u8, pub serializer: *mut Serializer }
unsafe extern "C" {
    fn reserve(b: *mut Buffer, length: usize, additional: usize, align: usize, size: usize);
    fn string_body(b: *mut Buffer, p: *const u8, n: usize);
    fn gas_field(c: *mut Compound, p: *const u8, n: usize, gas: *const u64) -> u64;
    fn bytes_field(c: *mut Compound, p: *const u8, n: usize, bytes: *const u64) -> u64;
    fn invalid_compound() -> !;
}
#[inline(always)]
unsafe fn byte(b: *mut Buffer, value: u8) {
    if (*b).capacity == (*b).length { reserve(b, (*b).length, 1, 1, 1); }
    (*b).data.add((*b).length).write(value);
    (*b).length += 1;
}
#[no_mangle]
pub unsafe extern "C" fn json_outcome(value: *const Outcome, serializer: *mut Serializer) -> u64 {
    let b = (*serializer).output;
    if (*value).tag != 0 {
        let name: &[u8] = match (*value).tag {
            1 => b"OutOfGas", 2 => b"Error", 3 => b"UnexpectedError",
            _ => core::hint::unreachable_unchecked(),
        };
        byte(b, b'"');
        string_body(b, name.as_ptr(), name.len());
        byte(b, b'"');
        return 0;
    }
    byte(b, b'{');
    byte(b, b'"');
    string_body(b, b"Ok".as_ptr(), 2);
    byte(b, b'"');
    byte(b, b':');
    byte(b, b'{');
    let mut compound = Compound { state: 0, variant: 1, serializer };
    let error = gas_field(&mut compound, b"gas_used".as_ptr(), 8, &(*value).gas);
    if error != 0 { return error; }
    if compound.state == 1 { invalid_compound(); }
    let error = bytes_field(&mut compound, b"bytes".as_ptr(), 5, (*value).bytes.as_ptr());
    if error != 0 { return error; }
    if compound.state == 1 { invalid_compound(); }
    let b = (*compound.serializer).output;
    if compound.variant != 0 { byte(b, b'}'); }
    byte(b, b'}');
    0
}
