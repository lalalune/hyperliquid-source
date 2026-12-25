"""Restrict a build copy of serde_json to borrowed writers and outline u64 formatting."""
import hashlib
from pathlib import Path
import sys

p = Path(sys.argv[1]) / "src/ser.rs"
assert hashlib.sha256(p.read_bytes()).hexdigest() == "f2b8cc0b97e30c49dbc58698fa22c14a7d56ea616cdb57b067835a59af49a75f"
s = p.read_text()
a = s.index("impl<'a, W, F> ser::Serializer for")
b = s.index("struct NumberStrEmitter", a)
s = s[:a] + s[a:b].replace("    W: io::Write,",
                           "    W: io::Write + core::ops::DerefMut, W::Target: io::Write,") + s[b:]
for name in ("to_writer", "to_writer_pretty"):
    s = s.replace(f"fn {name}<W, T>(writer: W", f"fn {name}<W, T>(mut writer: W")
for name in ("new", "pretty"):
    s = s.replace(f"Serializer::{name}(writer);", f"Serializer::{name}(&mut writer);")
s = s.replace("tri!(to_writer_pretty(&mut writer, value));",
              "tri!(value.serialize(&mut Serializer::pretty(&mut writer)));")
# Keep source coordinates of panic sites. This probe only writes into a Vec.
lines = s.splitlines(keepends=True)
assert "fn serialize_u64" in lines[141]
lines[142:145] = [
    "        #[inline(never)] fn write_u64<W: ?Sized + io::Write>(writer: &mut W, value: u64) {\n",
    '            let mut buf = itoa::Buffer::new(); writer.write_all(buf.format(value).as_bytes()).expect("memory writer");\n',
    "        } write_u64(&mut *self.writer, value); Ok(())\n",
]
assert "unreachable!" in lines[663] and "current_indent" in lines[2021]
p.write_text("".join(lines))
