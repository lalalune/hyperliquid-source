"""Isolate serde and pretty JSON writer choices for the trailingStop probe."""
from hashlib import sha256
from pathlib import Path
import sys

out = Path(sys.argv[1])
serde = out / "serde/src/private/ser.rs"
lines = serde.read_text().splitlines(keepends=True)
assert lines[287].strip() == "fn serialize_struct("
lines.insert(287, "    #[inline]\n")
serde.write_text("".join(lines))

p = out / "json/src/ser.rs"
assert sha256(p.read_bytes()).hexdigest() == "42f2fb3213c240b4ffb39580c5577f210fac438b7b47f05fb3bde95b8b7826a4"
lines = p.read_text().splitlines(keepends=True)
for n in (646, 732, 2095):
    assert "#[inline(" in lines[n-1]
    lines[n-1] = lines[n-1].split("#")[0] + "#[inline]\n"
s = "".join(lines)
s = s.replace("#[inline]\n    fn serialize_newtype_variant", "#[inline(always)]\n    fn serialize_newtype_variant", 1)
a = s.index("        tri!(self", s.index("fn serialize_newtype_variant<T>"))
b = s.index("        tri!(value.serialize", a)
c = s.index("\n    }", b)
s = s[:a] + """        #[inline(always)]
        fn open<W: ?Sized + io::Write, F: Formatter>(
            writer: &mut W, formatter: &mut F, variant: &str,
        ) -> Result<()> {
            tri!(formatter.open_variant(writer).map_err(Error::io));
            tri!(format_escaped_str(writer, formatter, variant).map_err(Error::io));
            tri!(formatter.end_object_key(writer).map_err(Error::io));
            tri!(formatter.begin_object_value(writer).map_err(Error::io));
            Ok(())
        }
        tri!(open(&mut *self.writer, &mut self.formatter, variant));
""" + s[b:c].replace("&mut self.writer", "&mut *self.writer") + s[c:]

# Keep the writer borrowed through the opening brace, indentation and key.
marker = "    #[inline]\n    fn begin_object_key<W>"
assert s.count(marker) == 2
before, middle, after = s.split(marker)
method = """
    #[inline(always)]
    fn open_variant<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
"""
key = """
    }
    /// Begin a key.
    #[inline(always)]
    fn begin_object_key<W>"""
s = before + method + """        tri!(self.begin_object(writer));
        self.begin_object_key(writer, true)""" + key + middle + method + r"""        let depth = self.current_indent + 1;
        self.current_indent = depth;
        self.has_value = false;
        tri!(writer.write_all(b"{"));
        tri!(writer.write_all(b"\n"));
        if self.indent.is_empty() { return Ok(()) }
        indent(writer, depth, self.indent)""" + key + after
s = s.replace("write_part(writer, ", "writer.write_all(")
i = s.index("    fn end_object<W>", s.index("self.current_indent -= 1;"))
j = s.index("    fn open_variant", i)
s = s[:i] + s[i:j].replace("tri!(indent(writer, self.current_indent, self.indent));",
    """if self.current_indent > 0 && !self.indent.is_empty() {
                tri!(indent(writer, self.current_indent, self.indent));
            }""") + s[j:]
p.write_text(s)
