"""Check admission and revalidation in the same build as the resume resolver."""
import json
from pathlib import Path
import runpy
import struct
import subprocess

here = Path(__file__).resolve().parent
b = runpy.run_path(str(here.parent/"resume-pair/check.py"))
p, o, root, src = (b[k] for k in ("p", "o", "root", "src"))
ctx, d, x = p["ctx"], p["d"], p["x"]
fragment = o.src/"admission_row.rs"
observe = (here/"observe.rs").read_text(encoding="utf-8")
main = b["main"].replace("        let mut called = false;", observe+"        let mut called = false;")
src.write_text(b["body"]+fragment.read_text(encoding="utf-8")+main+b["probe"], encoding="utf-8")
obj = root/"admit.o"
o.run(*b["args"], "--emit=obj", "-o", obj)
va = 0x2c66560
target, ins = o.body(va)
assert len(target) == 462
print("admission", target.hex())
rows = o.run("objdump", "-h", obj).splitlines()
helper, = [l.split() for l in rows if ".text." in l and "CharSearcher" in l and "next_match" in l]
asset, = [l.split() for l in rows if ".text." in l and "resolve_owned_asset" in l]
start = int(asset[5], 16)
assert obj.read_bytes()[start:start+int(asset[2], 16)] == b["raw"]
print("same asset compiler bytes", o.sha(b["raw"]))
row, = [l.split() for l in rows if ".text." in l and "admission_row" in l]
label, size, start = row[1], int(row[2], 16), int(row[5], 16)
raw = obj.read_bytes()[start:start+size]
block = o.run("objdump", "-r", obj).split("RELOCATION RECORDS FOR ["+label+"]:")[1].split("\n\n")[0]
print(block)
deps = [l.split() for l in block.splitlines()[2:]]
bindings = [(0x7f, helper[1], 0x43cd290), (0xa9, "named_row", 0x64e6a68),
            (0xce, "named_asset", 0x64e69b8)]
placed = bytearray(raw)
for (off, symbol, dest), (offset, kind, value) in zip(bindings, deps, strict=True):
    assert int(offset, 16) == off and symbol in value and value.endswith("-0x0000000000000004")
    assert kind == ("R_X86_64_PLT32" if symbol.startswith(".") else "R_X86_64_GOTPCREL")
    struct.pack_into("<i", placed, off, dest-(va+off+4))
matches = sum(a == b for a, b in zip(raw, target))
print("raw", matches, size, "placed differences", [i for i,(a,b) in enumerate(zip(placed,target)) if a != b])
assert placed == target and raw != target
for off in [b[0] for b in bindings]+[0x18, 0xb3, 0xd8]:
    placed[off] ^= 1
    assert placed != target
    placed[off] ^= 1
print("rejected 6 mutations")
result = dict(address=hex(va), target_sha256=o.sha(o.data), target_size=len(target),
              target_body_sha256=o.sha(target), size=size, label=label,
              source_sha256=o.sha(src.read_bytes()), fragment_sha256=o.sha(fragment.read_bytes()),
              compiler_hex="admit.hex", raw_sha256=o.sha(raw), raw_equal=False, raw_matching=matches,
              dependencies=deps, placement=bindings, placed_equal=True, placed_sha256=o.sha(placed))
(root/"admit.hex").write_text(raw.hex()+"\n", encoding="utf-8")
(root/"admit.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")

replay = runpy.run_path(str(here/"oracle.py"))["replay"]
records = replay(p)
expected = b"".join(r+p["expected"][i*155:(i+1)*155] for i, r in enumerate(records))
o.run(*b["args"], "-o", root/"admit")
got = subprocess.run([root/"admit"], input=p["inputs"], capture_output=True, check=True).stdout
print("joined admission and resume", len(records), o.sha(expected), o.sha(got))
assert got == expected
for at, old, new in [(0x2c66578, 100, 99), (0x2c4860b, 0x74, 0x75)]:
    assert d.machine().read_code(at, 1)[0] == old
    changed = replay(p, {at: new})
    count = sum(a != b for a, b in zip(records, changed, strict=True))
    print("target mutation", hex(at), count)
    assert count
