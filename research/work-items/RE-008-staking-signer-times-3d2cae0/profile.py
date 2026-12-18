"""Inlining choices for the serde_json error and sorted-ring iteration in disposable copies."""
from pathlib import Path
import sys

root = Path(sys.argv[1])
ser = root / "json/src/ser.rs"
s = ser.read_text()
a = s.index("struct RawValueStrEmitter")
b = s.index("    fn serialize_seq", a)
c = s.index("    fn serialize_tuple", b)
original = 'Err(ser::Error::custom("expected RawValue"))'
assert s[b:c].count(original) == 1
replacement = """#[inline(never)]
        #[cold]
        fn reject<E: ser::Error>() -> E {
            ser::Error::custom("expected RawValue")
        }
        Err(reject())"""
ser.write_text(s[:b] + s[b:c].replace(original, replacement) + s[c:])

err = root / "json/src/error.rs"
s = err.read_text()
a = s.index("impl ser::Error for Error {")
err.write_text(s[:a] + s[a:].replace("#[cold]", "#[cold]\n    #[inline(always)]", 1))

s = (root / "src/l1_map.rs").read_text()
assert s.count("Entries::Small(e.iter())") == 1
s = s.replace("Entries::Small(e.iter())", "Entries::Small(ring_iter(e))")
wrapper = """
fn ring_iter<T>(ring: &VecDeque<T>) -> vec_deque::Iter<'_, T> {
    ring.iter()
}
type Row = (super::CSigner, super::Time);
#[no_mangle]
pub fn signer_rows() -> for<'a> fn(&'a VecDeque<Row>) -> vec_deque::Iter<'a, Row> {
    ring_iter::<Row>
}
"""
for mode, hint in [("outlined", "#[inline(never)]"), ("inline", "#[inline]")]:
    (root / (mode+".rs")).write_text(s + "\n" + hint + wrapper)
