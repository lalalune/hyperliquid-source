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
if "default" not in sys.argv[2]:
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
s = "".join(lines)
p.write_text(s)
err = src / "error.rs"
lines = err.read_text().splitlines(keepends=True)
idx, = [i for i, line in enumerate(lines) if "fn syntax(" in line]
lines.insert(idx, "    #[inline(never)]\n")
err.write_text("".join(lines))

# Outline newline and closing brace writes on the nonempty end_object path.
lines = p.read_text().splitlines(keepends=True)
k = next(i for i, line in enumerate(lines) if "fn indent" in line) - 2285
assert "tri!(writer.write_all" in lines[2042+k]
lines[2046+k] = lines[2046+k].replace("writer.write_all(", "write_part(writer, ")
lines[2042+k] = lines[2042+k].replace("writer.write_all(", "write_part(writer, ")
assert lines[2285+k].startswith("fn indent")
lines.insert(2285+k, "#[inline(always)]\n")
p.write_text("".join(lines) + """#[inline(never)]
/// Write an indentation or delimiter fragment.
pub fn write_part<W: ?Sized + io::Write>(w: &mut W, bytes: &[u8]) -> io::Result<()> {
    w.write_all(bytes)
}
""")

s=p.read_text()
s=s.replace("    #[inline]\n    fn serialize_struct_variant(", "    #[inline(never)]\n    fn serialize_struct_variant(",1)
k=s.index("impl<'a, W, F> ser::SerializeStructVariant for Compound")
a=s.index("#[inline]",k)
b=s.index("#[inline]",a+10)
s=s[:a]+"#[inline(always)]"+s[a+9:b]+"#[inline(never)]"+s[b+9:]
s=s.replace("    #[inline]\n    fn begin_object_value<W>", "    #[inline(always)]\n    fn begin_object_value<W>")
p.write_text(s)

s=p.read_text()
s=s.replace('writer.write_all(b"null")','write_part(writer,b"null")')
s=s.replace('    #[inline]\n    fn serialize_none(self)', '    #[inline(always)]\n    fn serialize_none(self)',1)
s=s.replace('    #[inline]\n    fn serialize_some<T>', '    #[inline(always)]\n    fn serialize_some<T>',1)
s=s.replace('    #[inline]\n    fn serialize_unit(self)', '    #[inline(always)]\n    fn serialize_unit(self)',1)
p.write_text(s)

s=p.read_text().replace('.write_null(&mut self.writer)', '.write_null(&mut *self.writer)')
a=s.index("fn write_u32<W>")
s=s[:a]+s[a:].replace("writer.write_all(s.as_bytes())","write_part(writer,s.as_bytes())",1)
a=s.index("impl<'a, W, F> ser::SerializeStructVariant for Compound")
b=s.index("Compound::Map { .. } =>",a)
c=s.index("#[cfg",b)
s=s[:b]+"""Compound::Map { .. } => {
                ser::SerializeMap::serialize_key(self,key)?;
                let Compound::Map {ser,..}=self else { unreachable!() };
                write_part(&mut *ser.writer,b": ").map_err(Error::io)?;
                value.serialize(&mut **ser)?;
                ser.formatter.end_object_value(&mut ser.writer).map_err(Error::io)
            }
            """+s[c:]
assert sys.argv[2] == "ordinary"
s=s.replace("    #[inline(always)]\n    fn serialize_value<T>", "    #[inline]\n    fn serialize_value<T>")
p.write_text(s)

s=p.read_text()
s+="""
#[inline(always)]
fn invalid_map_state() -> ! { unreachable!() }
"""
k=s.index("fn serialize_value<T>")
s=s[:k]+s[k:].replace("Compound::RawValue { .. } => unreachable!()", "Compound::RawValue { .. } => invalid_map_state()",1).replace("let Compound::Map {ser,..}=self else { unreachable!() }", "let Compound::Map {ser,..}=self else { invalid_map_state() }")
p.write_text(s)

s = p.read_text()
a = s.index("    #[inline]\n    fn serialize_value<T>")
b = s.index("    #[inline(always)]\n    fn end(self)",a)
v = s[a:b].replace("fn serialize_value<T>(&mut self, value: &T)", "pub fn projected_value<'t,T:'t>(&mut self, get:impl FnOnce()->&'t T)").replace("tri!(ser", "let value=get();\n                tri!(ser",1)
s += """
impl<'a,W,F> Compound<'a,W,F> where W: io::Write+core::ops::DerefMut, W::Target:io::Write,F:Formatter {
    /// Serialize a field selected after the key was emitted.
""" + v + "}\n"
p.write_text(s)

s=p.read_text()
# Leave sequence traversal in a separate monomorphization.
at = s.index("    #[inline]\n    fn serialize_bool(")
s = s[:at] + """    #[inline(never)]
    fn collect_seq<I: IntoIterator>(self, items: I) -> Result<()>
    where
        I::Item: Serialize,
    {
        use serde::ser::SerializeSeq;
        let iter = items.into_iter();
        let (lower, upper) = iter.size_hint();
        let mut out = self.serialize_seq(upper.filter(|n| *n == lower))?;
        for item in iter {
            out.serialize_element(&item)?;
        }
        out.end()
    }

""" + s[at:]
p.write_text(s)
