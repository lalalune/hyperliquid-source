"""Apply only to a temporary ordinary pretty-force-epoch source tree."""
from hashlib import sha256
from pathlib import Path
import sys

p = Path(sys.argv[1]) / "ser.rs"
assert sha256(p.read_bytes()).hexdigest() == "42f2fb3213c240b4ffb39580c5577f210fac438b7b47f05fb3bde95b8b7826a4"
lines = p.read_text().splitlines(keepends=True)
for n in (646, 2095):
    assert lines[n-1].strip() == "#[inline(never)]"
    lines[n-1] = lines[n-1].replace("inline(never)", "inline")
s = "".join(lines).replace("write_part(writer, ", "writer.write_all(")
s = s.replace("begin_object(&mut self.writer)", "begin_object(&mut *self.writer)")
lines = s.splitlines(keepends=True)
assert lines[637].strip() == "#[inline(always)]" and "serialize_entry" in lines[638]
lines[637] = "    #[inline(never)]\n"
assert lines[157].strip() == "#[inline(never)]" and "fn write_u64" in lines[158]
lines[157] = "        #[inline(always)]\n"
assert "buf.format(value)" in lines[160]
lines[160] = lines[160].replace("buf.format(value)", "digits::<W, _>(value, &mut buf)")
mode = sys.argv[2]
assert mode in ("ordinary", "forced")
assert "fn serialize_value" in lines[672] and lines[671].strip() == "#[inline(always)]"
if mode == "ordinary":
    lines[671] = "    #[inline]\n"
# Keep map entry outlined but expand key then value in the inner struct fields.
src = "".join(lines)
old = "ser::SerializeMap::serialize_entry(self, key, value)"
assert src.count(old) == 1
p.write_text(src.replace(old, "tri!(ser::SerializeMap::serialize_key(self, key)); ser::SerializeMap::serialize_value(self, value)"))
