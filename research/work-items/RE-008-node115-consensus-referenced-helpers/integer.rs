#![forbid(unsafe_code)]
pub fn unsigned(v: u64, b: &mut itoa::Buffer) -> &str {
    b.format(v)
}
pub fn signed(v: i64, b: &mut itoa::Buffer) -> &str {
    b.format(v)
}
pub fn index(v: usize, b: &mut itoa::Buffer) -> &str {
    b.format(v)
}
pub fn append(v: u64, out: &mut String) {
    out.push_str(itoa::Buffer::new().format(v))
}
pub fn extend(v: u64, out: &mut Vec<u8>) {
    out.extend_from_slice(itoa::Buffer::new().format(v).as_bytes())
}
pub fn pair(left: u64, right: u64, out: &mut String) {
    let mut scratch = itoa::Buffer::new();
    out.push_str(scratch.format(left));
    out.push(',');
    out.push_str(scratch.format(right));
}
