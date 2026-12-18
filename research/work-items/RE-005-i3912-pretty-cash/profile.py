"""Specialize an isolated serde_json 1.0.154 copy for a borrowed Vec and built-in formatters."""
import hashlib
from pathlib import Path
import sys

src = Path(sys.argv[1])
p = src / "ser.rs"
assert hashlib.sha256(p.read_bytes()).hexdigest() == "f2b8cc0b97e30c49dbc58698fa22c14a7d56ea616cdb57b067835a59af49a75f"
lines = p.read_text().splitlines(keepends=True)
for n, hint in [(619, "never"), (645, "always")]:
    assert lines[n - 1].strip() == "#[inline]"
    lines[n - 1] = f"    #[inline({hint})]\n"
s = "".join(lines)
# Each seq/map value gets a reborrow of the writer and the parent's current
# indentation. The built-in end hooks set the parent's has_value flag.
a = s.index("impl<'a, W, F> ser::Serializer for")
b = s.index("struct NumberStrEmitter", a)
middle = s[a:b].replace("    W: io::Write,", "    W: io::Write + core::ops::DerefMut, W::Target: io::Write,")
middle = middle.replace("    F: Formatter,", "    F: Formatter + Clone,")
s = s[:a] + middle + s[b:]
assert s.count("tri!(value.serialize(&mut **ser));") == 2
s = s.replace("tri!(value.serialize(&mut **ser));",
              "let mut nested = Serializer::with_formatter(&mut *ser.writer, ser.formatter.clone()); tri!(value.serialize(&mut nested));")
for name in ("to_writer", "to_writer_pretty"):
    s = s.replace(f"fn {name}<W, T>(writer: W", f"fn {name}<W, T>(mut writer: W")
for name in ("new", "pretty"):
    s = s.replace(f"Serializer::{name}(writer);", f"Serializer::{name}(&mut writer);")
s = s.replace("tri!(to_writer_pretty(&mut writer, value));",
              "tri!(value.serialize(&mut Serializer::pretty(&mut writer)));")
# Both built-in formatters use Formatter's default unsigned decimal writer.
a = s.index("    #[inline]\n    fn serialize_u64(")
b = s.index("    fn serialize_u128", a)
replacement = """    #[inline(always)]
    fn serialize_u64(self, value: u64) -> Result<()> {
        #[inline(never)]
        fn write_u64<W: ?Sized + io::Write>(writer: &mut W, value: u64) -> Result<()> {
            CompactFormatter.write_u64(writer, value).map_err(Error::io)
        }
        write_u64(&mut *self.writer, value)
    }

"""
s = s[:a] + replacement + s[b:]
p.write_text(s)
err = src / "error.rs"
lines = err.read_text().splitlines(keepends=True)
idx, = [i for i, line in enumerate(lines) if "fn syntax(" in line]
lines.insert(idx, "    #[inline(never)]\n")
err.write_text("".join(lines))
