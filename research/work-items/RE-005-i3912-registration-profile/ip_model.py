"""Build-only edits to copies of serde_core (MIT/Apache-2.0) and rmp (MIT)."""
from hashlib import sha256
from pathlib import Path
import sys

out = Path(sys.argv[1])
src = Path('src/node-runtime/vendor/serde_core-1.0.229/src/ser/impls.rs').read_bytes()
assert sha256(src).hexdigest() == '5ee7efc439345e8665da0bd79bc06c02a0506e5fd0f3a4cf11af0c7197eaa643'
src = src.decode()
digits = src[src.index('const DEC_DIGITS_LUT'):].split(';', 1)[0] + ';'
fmt = src[src.index('fn format_u8('):].split('\n}', 1)[0] + '\n}'
body = src[src.index('impl Serialize for net::Ipv4Addr'):].split('\n}', 1)[0] + '\n}'
body = body.replace('net::Ipv4Addr', 'Ipv4Addr').replace('self.octets()', 'self.0.octets()')
# Keep the fixed buffer specialization separate from the variable slice calls.
model = '''mod ip {
    use serde::{Serialize, Serializer};
    use std::str;
    #[repr(transparent)]
    pub struct Ipv4Addr(pub std::net::Ipv4Addr);
''' + digits + '\n#[inline(never)]\npub ' + fmt + '\n'
model += '#[inline(always)]\n' + fmt.replace('fn format_u8', 'fn first_octet') + '\n'
model += body.replace('written = format_u8', 'written = first_octet') + '\n}\n'
validator = out/'validator.rs'
validator.write_text(validator.read_text().replace('use std::net::Ipv4Addr;', 'use crate::ip::Ipv4Addr;'))
main = out/'main.rs'
main.write_text(main.read_text().replace('fn main() {', '''fn main() {
    black_box(rmp::encode::write_bin_len::<Vec<u8>> as fn(&mut Vec<u8>, u32) -> _);
    black_box(rmp::encode::write_array_len::<Vec<u8>> as fn(&mut Vec<u8>, u32) -> _);
    black_box(ip::format_u8 as fn(u8, &mut [u8]) -> usize);''') + model)

if sys.argv[2] == 'ipv4':
    # Keep both length writers in the same module without changing their Rust bodies.
    parent = out/'rmp/src/encode/mod.rs'
    child = parent.with_name('bin.rs')
    text = child.read_text()
    start = text.index('pub fn write_bin_len')
    end = text.index('\n}', start) + 2
    child.write_text(text[:start] + 'use super::write_bin_len;' + text[end:])
    parent.write_text(parent.read_text().replace('write_bin, write_bin_len', 'write_bin') +
                      '\n' + text[start:end] + '\n')
