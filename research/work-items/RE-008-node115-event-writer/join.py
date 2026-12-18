"""MIT. Replace the event sink probe's time and storage boundaries."""
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
model = Path("model.rs")
s = model.read_text()
s = s[:s.index("    fn now()")] + s[s.index("}\n// Only the nested"):]
s = s[:s.index("#[inline(never)]\nfn write(")] + s[s.index("#[inline]\nfn json"):]
assert s.count("write(") == 5
s = s.replace("w: &mut u64", "w: &mut base::records::Writer").replace("write(", "write_event(")
s = s.replace("black_box(visit as", """black_box(std::ptr::drop_in_place::<serde_json::Value> as *const ());
    black_box(std::ptr::drop_in_place::<base::records::Liner> as *const ());
    black_box(base::records::renew::<String> as *const ());
    black_box(visit as""")
model.write_text(s + (here/"writer.rs").read_text())

base = Path(sys.argv[1])
metrics = base/"metrics.rs"
metrics.write_text(metrics.read_text().replace(
    "now: NaiveDateTime) -> bool {", "now: &NaiveDateTime) -> bool { let now=*now;"))
records = base/"records.rs"
r = records.read_text().replace("fn line(&mut self, now: NaiveDateTime", "fn line(&mut self, now: &NaiveDateTime")
r = r.replace("self.line(now,", "self.line(&now,")
r = r.replace("    pub fn write<T", "    #[inline(always)]\n    pub fn write<T")
# Specialize flush/file on the record type to expose the direct file call across crates.
r = r.replace("fn file(", "fn file<T>(").replace("self.file().write_all", "self.file::<File>().write_all")
r = r.replace("    pub fn flush(", "    #[inline(always)]\n    pub fn flush<T>(")
r = r.replace("self.file().flush()", "self.file::<T>().flush()").replace("liner.flush()", "liner.flush::<T>()")
r = r.replace("                self.flush();", "                self.flush::<T>();")
r = r.replace("self.flush();", "self.flush::<File>();")
if sys.argv[2] == "no_flag":
    r = r.replace("self.flushed && FLUSH.load(Ordering::Relaxed)", "self.flushed")
records.write_text(r)
