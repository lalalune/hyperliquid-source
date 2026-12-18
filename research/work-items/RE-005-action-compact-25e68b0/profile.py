"""Specialize an isolated serde_json 1.0.154 copy for a borrowed compact writer."""
from pathlib import Path
import hashlib
import sys

path = Path(sys.argv[1])
assert hashlib.sha256(path.read_bytes()).hexdigest() == "f2b8cc0b97e30c49dbc58698fa22c14a7d56ea616cdb57b067835a59af49a75f"
s = path.read_text()
a = s.index("impl<'a, W, F> ser::Serializer for")
b = s.index("struct NumberStrEmitter", a)
inner = s[a:b].replace("#[inline]", "#[inline(always)]")
inner = inner.replace("    W: io::Write,", "    W: io::Write + core::ops::DerefMut, W::Target: io::Write,")
s = s[:a] + inner + s[b:]
for name in ("to_writer", "to_writer_pretty"):
    s = s.replace(f"fn {name}<W, T>(writer: W", f"fn {name}<W, T>(mut writer: W")
for name in ("new", "pretty"):
    s = s.replace(f"Serializer::{name}(writer);", f"Serializer::{name}(&mut writer);")
s = s.replace("format_escaped_str(&mut self.writer,", "format_escaped_str(&mut *self.writer,")
s = s.replace("fn format_escaped_str_contents<", "#[inline(never)]\nfn format_escaped_str_contents<")
s = s.replace("fn format_escaped_str<", "#[inline(always)]\nfn format_escaped_str<")
s = s.replace("    #[inline(always)]\n    fn serialize_key<T>", """    #[inline(always)]
    fn serialize_entry<K:?Sized+Serialize,V:?Sized+Serialize>(&mut self,k:&K,v:&V)->Result<()> {
        self.serialize_key(k)?;
        self.serialize_value(v)
    }
    #[inline(always)]
    fn serialize_key<T>""", 1)
s = s.replace('writer.write_all(b"null")', 'write_part(writer,b"null")')
s = s.replace(".write_null(&mut self.writer)", ".write_null(&mut *self.writer)")
s = s.replace("    #[inline]\n    fn end_object<W>", "    #[inline(always)]\n    fn end_object<W>", 1)
s = s.replace("end_object(&mut ser.writer)", "end_object(&mut *ser.writer)")
a = s.index("impl<'a, W, F> ser::SerializeStructVariant")
b = s.index("struct MapKeySerializer", a)
variant = s[a:b].replace("ser::SerializeStruct::serialize_field(self, key, value)", "self.entry(key,value)")
variant = variant.replace("ser.formatter.end_object(&mut *ser.writer)", 'write_part(&mut *ser.writer,b"}")')
s = s[:a] + variant + s[b:]
# Keep the same writer borrow across the variant prefix.
a = s.index("    fn serialize_struct_variant(")
b = s.index("    fn collect_str", a)
prefix = s[a:b].replace("        tri!(self", "        let writer=&mut *self.writer;\n        tri!(self", 1)
prefix = prefix.replace("&mut self.writer", "writer")
prefix = prefix.replace("tri!(self.serialize_str(variant));",
                        "tri!(format_escaped_str(writer, &mut self.formatter,variant).map_err(Error::io));")
prefix = prefix.replace("        self.serialize_map(Some(len))", """        self.formatter.begin_object(writer).map_err(Error::io)?;
        if len == 0 {
            self.formatter.end_object(writer).map_err(Error::io)?;
            Ok(Compound::Map{ser:self,state:State::Empty})
        } else {
            Ok(Compound::Map{ser:self,state:State::First})
        }""")
s = s[:a] + prefix + s[b:]
a = s.index("    fn write_u32<W>")
b = s.index("        let mut buffer", a)
c = s.index("\n    }", b)
s = s[:b] + '        writer.write_fmt(format_args!("{}", value))' + s[c:]
# Outline collection traversal separately from the map iterator setup.
a = s.index("    #[inline(always)]\n    fn serialize_bool(")
s = s[:a] + """    #[inline(never)]
    fn collect_seq<I: IntoIterator>(self, items:I)->Result<()> where I::Item:Serialize {
        use serde::ser::SerializeSeq;
        let iter = items.into_iter();
        let (lo, hi) = iter.size_hint();
        let mut seq = self.serialize_seq(hi.filter(|n| *n == lo))?;
        for item in iter { seq.serialize_element(&item)?; }
        seq.end()
    }

""" + s[a:]
path.write_text(s + Path(__file__).with_name("fields.rs").read_text())
