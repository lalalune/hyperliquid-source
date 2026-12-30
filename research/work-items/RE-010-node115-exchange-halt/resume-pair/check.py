"""Compare the complete resolver and replay the owned caller."""
import json
from pathlib import Path
import runpy
import struct
import subprocess

here = Path(__file__).resolve().parent
p = runpy.run_path(str(here.parent/"resume-payload/check.py"))
o, src = p["o"], p["src"]
root = o.root
fragment = o.src/"resume_pair.rs"
old = (o.src/"resume_owner.rs").read_text(encoding="utf-8")
assert p["new"].count(old) == 1
body = p["new"].replace(old, fragment.read_text(encoding="utf-8"))
# A second char pattern use keeps the generic core search boundary visible.
probe = "fn find_char(x: &str, c: char) -> Option<usize> { x.find(c) }\n"
main = "fn main()" + p["main"].replace("{", "{ core::hint::black_box(find_char as *const ());", 1)
args = [*p["parent"]["build"]["args"], "-L", root]
for tag, code in [("pair", body), ("strict", body.replace("<= 100", "< 100")),
                  ("last", body.replace("coin.split_once", "coin.rsplit_once"))]:
    src.write_text(code+main+probe, encoding="utf-8")
    o.run(*args, "-o", root/"pair")
    got = subprocess.run([root/"pair"], input=p["inputs"], capture_output=True, check=True).stdout
    assert len(got) == len(p["expected"])
    bad = [i//155 for i in range(0, len(got), 155)
           if got[i:i+155] != p["expected"][i:i+155]]
    print(tag, o.sha(src.read_bytes()), o.sha(got), len(bad), bad[:5])
    assert bool(bad) == (tag != "pair")
src.write_text(body+main+probe, encoding="utf-8")
obj = root/"pair.o"
o.run(*args, "--emit=obj", "-o", obj)
va = 0x2c4faf0
target, ins = o.body(va)
assert len(target) == 467
rows = o.run("objdump", "-h", obj).splitlines()
helper, = [l.split() for l in rows if ".text." in l and "CharSearcher" in l and "next_match" in l]
print("local core searcher", helper[1], int(helper[2], 16), "target", len(o.body(0x43cd290)[0]))
row, = [l.split() for l in rows if ".text." in l and "resolve_owned_asset" in l]
label, size, start = row[1], int(row[2], 16), int(row[5], 16)
raw = obj.read_bytes()[start:start+size]
block = o.run("objdump", "-r", obj).split("RELOCATION RECORDS FOR ["+label+"]:")[1].split("\n\n")[0]
print(block)
deps = [l.split() for l in block.splitlines()[2:]]
bindings = [(0x7f, helper[1], 0x43cd290), (0xa9, "named_row", 0x64e6a68),
            (0xcb, "named_asset", 0x64e69b8)]
placed = bytearray(raw)
for (off, symbol, dest), (offset, kind, value) in zip(bindings, deps, strict=True):
    assert int(offset, 16) == off and symbol in value and value.endswith("-0x0000000000000004")
    assert kind == ("R_X86_64_PLT32" if symbol.startswith(".") else "R_X86_64_GOTPCREL")
    struct.pack_into("<i", placed, off, dest-(va+off+4))
matches = sum(a == b for a, b in zip(raw, target))
print("raw", matches, size, "placed differences", [i for i,(a,b) in enumerate(zip(placed,target)) if a != b])
assert placed == target and raw != target
for off in [b[0] for b in bindings]+[0x18, 0xb3, 0xd5]:
    placed[off] ^= 1
    assert placed != target
    placed[off] ^= 1
print("rejected 6 mutations")
result = dict(address=hex(va), target_sha256=o.sha(o.data), target_size=len(target),
              target_body_sha256=o.sha(target), size=size, label=label,
              source_sha256=o.sha(src.read_bytes()), fragment_sha256=o.sha(fragment.read_bytes()),
              compiler_hex="resolver.hex", raw_sha256=o.sha(raw), raw_equal=False, raw_matching=matches,
              dependencies=deps, placement=bindings, placed_equal=True, placed_sha256=o.sha(placed))
(root/"resolver.hex").write_text(raw.hex()+"\n", encoding="utf-8")
(root/"resolver.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
