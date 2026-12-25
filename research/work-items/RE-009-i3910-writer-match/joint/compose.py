#!/usr/bin/env python3
"""Join the two existing MIT probes in a fresh scratch folder. No ELF inputs."""
from pathlib import Path
import sys

assert __debug__
root = Path("research/work-items")
out = Path(sys.argv[1])
variant = sys.argv[2]
assert variant in ("typed", "reverse", "erased", "threshold")
h = root / "RE-009-i3910-storage-dec24-row-writes/harness"
ct = root / "RE-009-i3910-table-entry-count"
src = (h / "row/src/lib.rs").read_text()
tab = (h / "table/src/lib.rs").read_text()
put = (h / "row/src/put.rs").read_text()
scan = (ct / "count.rs").read_text()
body = scan[scan.index("#[cfg(not(ctl_threshold))]"):scan.index("// Each table")]
# Keep two ordinary out-of-line key helpers for the iterator. The writer retains
# its inline versions. These are the same two methods as in the table-count crate.
body = body.replace("self.row_", "self.hub_") + """
trait Hub<K: Part, L: Part> {
    fn hub_prefix(&self, k: K) -> Vec<u8>;
    fn hub_key(&self, k: K, l: L) -> Vec<u8>;
}
impl<K: Part, L: Part> Hub<K, L> for Table<K, L> {
    #[inline(never)]
    fn hub_prefix(&self, k: K) -> Vec<u8> {
        let parts: &[Vec<u8>] = &[self.prefix.clone(), k.bytes()];
        parts.concat()
    }
    #[inline(never)]
    fn hub_key(&self, k: K, l: L) -> Vec<u8> {
        let parts: &[Vec<u8>] = &[self.hub_prefix(k), l.bytes()];
        parts.concat()
    }
}
"""
src = src.replace("pub mod tracker {", "pub mod tracker {\n    use std::time::Instant;")
src = src[:src.index("    /// Stand-in for the table scan.")] + body + src[src.index("\n}\nuse tracker::*;"):]
src = src.replace("L: Part", "L: Part + Default").replace("|| count(t, k)", "|| t.scan(k, L::default())")
put = put.replace("L: Part", "L: Part + Default")
tab = tab.replace("pub mod rocksdb;", "pub use ::rocksdb;")
assert "pub use ::rocksdb;" in tab and "t.scan(k, L::default())" in src
if variant != "erased":
    # Keep V in the table type. Rust infers V at all call sites. No sizes,
    # options, lookup behavior or arithmetic depend on the phantom parameter.
    tab = tab.replace("pub struct Table<K, L>", "pub struct Table<K, L, V = ()>")
    tab = tab.replace("PhantomData<(K, L)>", "PhantomData<(K, L, V)>")
    tab = tab.replace("impl<K: Part, L: Part> Table<K, L>", "impl<K: Part, L: Part, V> Table<K, L, V>")
    src = src.replace("Table<K, L>", "Table<K, L, V>")
    src = src.replace("impl<K: Part, L: Part + Default>", "impl<K: Part, L: Part + Default, V>")
    src = src.replace("fn track<'a>", "fn track<'a, V>").replace("fn entry<'a, K:", "fn entry<'a, V, K:")
    assert "PhantomData<(K, L, V)>" in tab
if variant == "reverse":
    lines = src.splitlines(keepends=True)
    for x, y in (("put_height", "put_place"), ("more", "more_place")):
        a, = [i for i, s in enumerate(lines) if s.startswith("pub fn " + x + "(")]
        b, = [i for i, s in enumerate(lines) if s.startswith("pub fn " + y + "(")]
        lines[a], lines[b] = lines[b], lines[a]
    src = "".join(lines)
# The additional iterator user retains the iterator destructor, as in count.rs.
src += """
#[no_mangle]
pub fn iter(t: &Table<[u8; 32], ()>) -> bool {
    let mut it = t.db.raw_iterator();
    it.seek_to_first();
    it.valid()
}
extern crate self as row;
"""
app = (h / "app/main.rs").read_text().split("\n", 1)[1]
src += app.replace("row::archive::drop_block", "row::iter as *const () as usize, row::archive::drop_block")
(out / "row.rs").write_text(src)
(out / "table.rs").write_text(tab)
(out / "put.rs").write_text(put)
for name, folder in [("jem_shim.rs", "app"), ("clock.rs", "table/src")]:
    (out / name).write_bytes((h / folder / name).read_bytes())
