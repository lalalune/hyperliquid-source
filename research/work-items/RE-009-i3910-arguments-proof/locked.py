"""Check a statically inspected Rust application linked against real jemalloc."""
import json
from pathlib import Path
import sys

from compiler import producer, unwind
from elf_records import Image, check, i32, only, relas, sha
from place import effective

here = Path(__file__).resolve().parent
ref = json.loads((here / "compiler.json").read_bytes())["a"]
placed = (here / "placed.bin").read_bytes()
root = Path(sys.argv[1])
elf, sec, sym, digest = producer(root)
check(digest == ref["object_sha256"] and sec.data().hex() == ref["object_hex"], "different CGU")
img = Image((root / "probe").read_bytes())
symbols = {s.name: s for s in img.sections[".symtab"].iter_symbols() if s["st_info"]["type"] == "STT_FUNC"}
fn = symbols[sym]
va, n = fn["st_value"], fn["st_size"]
linked = img.read(va, n)
fr, _ = unwind(elf, sec, img, va, n)
check(all(fr[k] == ref["unwind"][k] for k in ("cie", "fde", "lsda")), "different unwind input")
fields = [(o-va, k) for o, k, *_ in relas(img.elf, img.sections[".text"]) if va <= o < va+n]
check(fields == [(r["offset"], r["kind"]) for r in ref["references"]], "field census")
mask = {off+j for off, _ in fields for j in range(4)}
diff = {i for i, (a, b) in enumerate(zip(placed, linked, strict=True)) if a != b}
check(len(mask) == 216 and diff <= mask, "non-field differences")
print("Unmodified callback object", digest)
print("Linked application", sha(img.data))
print("Callback", hex(va), n, "bytes", n-len(diff), "equal before placement", n-len(mask), "non-field equal")
print("Linked callback bytes", linked.hex())
for role in ("malloc", "sdallocx"):
    name = "_rjem_" + role
    refs = [r for r in ref["references"] if r["role"] == role]
    slot = only(set(effective(linked, va, f["offset"]) for f in refs))
    ty, addr, _ = img.dynamic[slot]
    size = i32(img.frame(img.frames[addr]), 12)
    check((ty, addr, size) == (8, symbols[name]["st_value"], symbols[name]["st_size"]), "allocator")
    print(name, len(refs), "references to", hex(slot), "resolve to", hex(addr), "size", size)
