"""MIT. Specialize the existing clocked writer probe and vendored serde_json."""
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
writer = here.parent / "RE-008-node115-event-writer"
sink = here.parent / "RE-008-node115-event-sink"
mode = sys.argv[1]
base = Path("probe/base/src")
subprocess.run([sys.executable, "-B", sink / "model.py", "first"], check=True)
subprocess.run([sys.executable, "-B", writer / "join.py", base, "first"], check=True)
Path("model.rs").rename("writer.rs")

records = base / "records.rs"
r = records.read_text().replace("fn line(", "fn line<T>(")
r = r.replace("pub fn text(", "#[inline(always)] pub fn text<T>(")
r = r.replace("self.line(&now", "self.line::<T>(&now")
r = r.replace("pub fn put<T", "#[inline(never)]\npub fn put<T")
r = r.replace("liner.text(*now", "liner.text::<T>(*now")
if mode == "newline":
    r = r.replace(r"text.push('\n')", r"text.push('\r')")
records.write_text(r)

value = Path("j/src/value/ser.rs")
value.write_text(value.read_text().replace(
    "impl Serialize for Value {\n    #[inline]", "impl Serialize for Value {\n    #[inline(never)]"))
src = Path("j/src/ser.rs")
adapter = (here / "decimal.rs").read_text()
call = "decimal::<_, W>(value, &mut buffer)"
if mode == "shared":
    adapter = adapter.replace(", W: ?Sized", "")
    call = "decimal(value, &mut buffer)"
text = src.read_text()
assert text.count("let s = buffer.format(value);") == 10
src.write_text(text.replace("let s = buffer.format(value);", f"let s = {call};") + "\n" + adapter)
