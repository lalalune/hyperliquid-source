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
for n in (141, 1654):
    assert lines[n-1].strip() == "#[inline]"
    lines[n-1] = "    #[inline(always)]\n"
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
s = s.replace(".write_u64(&mut self.writer, value)", ".write_u64(&mut *self.writer, value)", 1)
p.write_text(s)
err = src / "error.rs"
lines = err.read_text().splitlines(keepends=True)
idx, = [i for i, line in enumerate(lines) if "fn syntax(" in line]
lines.insert(idx, "    #[inline(never)]\n")
err.write_text("".join(lines))
