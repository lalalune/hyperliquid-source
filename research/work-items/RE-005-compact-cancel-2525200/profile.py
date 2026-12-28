"""Specialize a scratch copy of the compact serde_json probe for cancellation rows."""
from pathlib import Path
import sys

path = Path(sys.argv[1])
s = path.read_text(encoding="utf-8")
# Restore the vendor u32 conversion. Outline both itoa specializations as in
# RE-005-i3912-pretty-signature. Use serde_core's own collect_seq.
vendor = Path("src/node-runtime/vendor/serde_json-1.0.154/src/ser.rs").read_text(encoding="utf-8")
lo, hi = "    fn write_u32<W>", "    fn write_u128<W>"
numbers = vendor[vendor.index(lo):vendor.index(hi)]
s = s[:s.index(lo)] + numbers.replace("buffer.format(value)", "digits::<W,_>(value,&mut buffer)") + s[s.index(hi):]
s = s[:s.index("    #[inline(never)]\n    fn collect_seq")] + s[s.index("    #[inline(always)]\n    fn serialize_bool"):]
for w in ["u32", "u64"]:
    s = s.replace(f".write_{w}(&mut self.writer, value)", f".write_{w}(&mut *self.writer, value)", 1)
s += """
#[inline(never)]
fn digits<W: ?Sized, I: itoa::Integer>(value: I, buf: &mut itoa::Buffer) -> &str {
    buf.format(value)
}

impl<'a, W, F> Compound<'a, W, F>
where W: io::Write + core::ops::DerefMut, W::Target: io::Write, F: Formatter {
    /// Repeated field shared by the two row types.
    #[inline(never)]
    pub fn asset_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Result<()> {
        match self {
            Compound::Map { .. } => ser::SerializeMap::serialize_entry(self, key, value),
            _ => Err(invalid_raw_value()),
        }
    }
}
"""
fields = """        if key == "a" || key == "asset" {
            return self.asset_field(key, value);
        }
"""
if sys.argv[2] == "compact":
    # Only the numeric ID field uses a fresh compact reborrow.
    fields += """        if key == "o" {
            if let Compound::Map { .. } = self {
                ser::SerializeMap::serialize_key(self, key)?;
                if let Compound::Map { ser, .. } = self {
                    ser.formatter.begin_object_value(&mut ser.writer).map_err(Error::io)?;
                    return value.serialize(&mut Serializer::new(&mut *ser.writer));
                }
                unreachable!()
            }
        }
"""
    for old, new in (
        ("self.writer, self.formatter, s)", "self.writer, s, self.formatter)"),
        ("writer, formatter, value)", "writer, value, formatter)"),
    ):
        s = s.replace("format_escaped_str_contents(" + old, "format_escaped_str_contents(" + new)
    s = s.replace("    formatter: &mut F,\n    value: &str,", "    value: &str,\n    formatter: &mut F,")
else:
    assert sys.argv[2] == "control"
at = s.index("        match self {", s.index("    fn serialize_field<T>(&mut self, key:"))
path.write_text(s[:at] + fields + s[at:], encoding="utf-8")
error = path.with_name("error.rs")
error.write_text(error.read_text(encoding="utf-8").replace("    pub(crate) fn syntax(", "    #[inline(never)]\n    pub(crate) fn syntax("), encoding="utf-8")
