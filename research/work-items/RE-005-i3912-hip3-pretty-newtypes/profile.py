"""Apply only to a temporary ordinary pretty-force-epoch source tree."""
from hashlib import sha256
from pathlib import Path
import sys

p = Path(sys.argv[1]) / "ser.rs"
assert sha256(p.read_bytes()).hexdigest() == "42f2fb3213c240b4ffb39580c5577f210fac438b7b47f05fb3bde95b8b7826a4"
mode = sys.argv[2]
assert mode in ("ordinary", "indirect")
lines = p.read_text().splitlines(keepends=True)
for n in (646, 2095):
    assert lines[n-1].strip() == "#[inline(never)]"
    lines[n-1] = lines[n-1].replace("inline(never)", "inline")
s = "".join(lines).replace("write_part(writer, ", "writer.write_all(")
if mode == "ordinary":
    s = s.replace("begin_object(&mut self.writer)", "begin_object(&mut *self.writer)")
p.write_text(s)
