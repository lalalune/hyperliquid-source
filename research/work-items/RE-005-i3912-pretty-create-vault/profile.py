"""Keep serialize_key and Error::syntax outlined in an isolated serde_json 1.0.154 copy."""
import hashlib
from pathlib import Path
import sys

src = Path(sys.argv[1])
p = src / "ser.rs"
assert hashlib.sha256(p.read_bytes()).hexdigest() == "f2b8cc0b97e30c49dbc58698fa22c14a7d56ea616cdb57b067835a59af49a75f"
lines = p.read_text().splitlines(keepends=True)
assert lines[618].strip() == "#[inline]"
lines[618] = "    #[inline(never)]\n"
for n in (134, 141, 1643, 1654, 189, 645, 668, 691, 717, 1874, 2027):
    assert lines[n-1].strip() == "#[inline]", (n, lines[n-1])
    lines[n-1] = "    #[inline(always)]\n"
lines[2068] = "#[inline(always)]\n" + lines[2068]
lines[2078] = "#[inline(never)]\n" + lines[2078]
lines[618] = """    #[inline(always)]
    fn serialize_entry<K: ?Sized + Serialize, V: ?Sized + Serialize>(
        &mut self, key: &K, value: &V,
    ) -> Result<()> {
        tri!(self.serialize_key(key));
        self.serialize_value(value)
    }

""" + lines[618]
s = "".join(lines)
# Specialize to borrowed writers. Pass the inner writer directly to the integer formatter.
a = s.index("impl<'a, W, F> ser::Serializer for")
b = s.index("struct NumberStrEmitter", a)
s = s[:a] + s[a:b].replace("    W: io::Write,", "    W: io::Write + core::ops::DerefMut, W::Target: io::Write,") + s[b:]
for name in ("to_writer", "to_writer_pretty"):
    s = s.replace(f"fn {name}<W, T>(writer: W", f"fn {name}<W, T>(mut writer: W")
for name in ("new", "pretty"):
    s = s.replace(f"Serializer::{name}(writer);", f"Serializer::{name}(&mut writer);")
s = s.replace("tri!(to_writer_pretty(&mut writer, value));",
              "tri!(value.serialize(&mut Serializer::pretty(&mut writer)));")
s = s.replace(".write_u32(&mut self.writer, value)", ".write_u32(&mut *self.writer, value)", 1)
s = s.replace(".write_u64(&mut self.writer, value)", ".write_u64(&mut *self.writer, value)", 1)
s = s.replace("format_escaped_str(&mut self.writer,", "format_escaped_str(&mut *self.writer,")
s = s.replace("end_object(&mut ser.writer)", "end_object(&mut *ser.writer)")
s = s.replace("format_escaped_str_contents(self.writer, self.formatter, s)",
              "format_escaped_str_contents(self.writer, s, self.formatter)")
s = s.replace("format_escaped_str_contents(writer, formatter, value)",
              "format_escaped_str_contents(writer, value, formatter)")
s = s.replace("    formatter: &mut F,\n    value: &str,", "    value: &str,\n    formatter: &mut F,")
# Keep conversion independent of the writer and specialize per writer type.
start = s.index("fn write_u32<W>")
end = s.index("fn write_u128<W>", start)
assert s[start:end].count("buffer.format(value)") == 2
s = s[:start] + s[start:end].replace("buffer.format(value)", "digits::<W, _>(value, &mut buffer)") + s[end:]
s += """#[inline(never)]
fn digits<W: ?Sized, I: itoa::Integer>(value: I, buf: &mut itoa::Buffer) -> &str {
    buf.format(value)
}
"""
s = s.replace("tri!(wr.write_all(s));", "wr.write_all(s)?;")
lines = s.splitlines(keepends=True)
for lo, hi in ((282, 305), (482, 528), (1980, 2026)):
    for i in range(lo-1, hi):
        lines[i] = lines[i].replace("#[inline]", "#[inline(always)]")
if sys.argv[2] == "ordinary":
    assert "fn serialize_value" in lines[653]
    lines[652] = "    #[inline]\n"
else:
    assert sys.argv[2] == "forced"
s = "".join(lines)
s=s.replace("impl Formatter for CompactFormatter {}", """impl Formatter for CompactFormatter {
    #[inline(always)]
    fn write_u64<W: ?Sized + io::Write>(&mut self, writer:&mut W, value:u64) -> io::Result<()> {
        #[inline(never)]
        fn write_number<W: ?Sized + io::Write>(writer:&mut W,value:u64)->io::Result<()> {
            writer.write_all(itoa::Buffer::new().format(value).as_bytes())
        }
        write_number(writer,value)
    }
}""")
a=s.index("fn serialize_newtype_struct<T>")
b=s.index("value.serialize(self)",a)
s=s[:b]+"""if _name == "Nonce" {
            return value.serialize(&mut Serializer::new(&mut *self.writer));
        }
        """+s[b:]
a=s.index("impl<'a, W, F> ser::SerializeStruct for")
b=s.index("fn end(self)",a)
s=s[:b].rstrip().removesuffix("#[inline(always)]")+"#[inline(never)]\n    "+s[b:]
s=s.replace("Compound::Map { .. } => ser::SerializeMap::serialize_entry(self, key, value),",
    """Compound::Map { .. } => {
                if key == "maxUsdcFee" {
                    optional_entry(self,key,value)
                } else {
                    ser::SerializeMap::serialize_entry(self,key,value)
                }
            },""",1)
s += """#[inline(never)]
/// Write one optional field out of line.
pub fn optional_entry<M: ser::SerializeMap,T: ?Sized+Serialize>(m:&mut M,key:&str,value:&T) -> core::result::Result<(),M::Error> {
    m.serialize_entry(key,value)
}
"""
s=s.replace("    #[inline]\n    fn serialize_newtype_struct<T>", "    #[inline(always)]\n    fn serialize_newtype_struct<T>",1)
p.write_text(s)
err = src / "error.rs"
lines = err.read_text().splitlines(keepends=True)
idx, = [i for i, line in enumerate(lines) if "fn syntax(" in line]
lines.insert(idx, "    #[inline(never)]\n")
err.write_text("".join(lines))
