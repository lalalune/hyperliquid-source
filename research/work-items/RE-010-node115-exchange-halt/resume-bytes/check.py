"""Compile the owned error path and compare the entire metadata FDE."""
import json
from pathlib import Path
import runpy
import struct
import subprocess

here = Path(__file__).resolve().parent
idx = runpy.run_path(str(here.parent/"resume-index/check.py"))
build, ctx, o = idx["build"], idx["ctx"], idx["o"]
root = o.root
source = o.src/"resume_bytes.rs"
ext = build["ext"]
before = ext.read_text(encoding="utf-8")
assert before.count("coin.to_owned()") == 1
ext.write_text(before.replace("coin.to_owned()", "resume_bytes::own_name(coin)"), encoding="utf-8")
flags = [*o.flags, "-Cllvm-args=--likely-branch-weight=1"]
print(*flags, o.sha(source.read_bytes()), o.sha(ext.read_bytes()))
lib = [*flags, "--crate-type=rlib", "--out-dir", root]
o.run(*lib, source)
o.run(*lib, "--extern", f"resume_bytes={root}/libresume_bytes.rlib", ext, "--emit=link,obj")
src = build["src"]
for code, inputs, expected in [
        (src.read_text(encoding="utf-8"), idx["inputs"], idx["got"]),
        (build["original"].split("// Resume arm after admission.")[0]
         + (o.src/"resume_owner.rs").read_text(encoding="utf-8")+build["wrapper"],
         b"".join(ctx["inputs"]), b"".join(ctx["expected"]))]:
    src.write_text(code, encoding="utf-8")
    o.run(*build["args"], "-L", root, "-o", root/"joined")
    got = subprocess.run([root/"joined"], input=inputs, capture_output=True, check=True).stdout
    assert got == expected
    print("joined", o.sha(src.read_bytes()), o.sha(inputs), o.sha(got))

line, = [l for l in ctx["rel"].splitlines() if l.startswith("00000000064df498 ")]
assert line.split()[2:] == ["R_X86_64_RELATIVE", "141e264"]
print(line)
va = 0x421a8b0
target, ins = o.body(va)
assert len(target) == 284 and len(ins) == 78
print(target.hex())
obj = root/"ext.o"
row, = [s.split() for s in o.run("objdump", "-h", obj).splitlines()
        if ".text." in s and "named_asset" in s]
label, size, start = row[1], int(row[2], 16), int(row[5], 16)
raw = obj.read_bytes()[start:start+size]
block = o.run("objdump", "-r", obj).split("RELOCATION RECORDS FOR ["+label+"]:")[1].split("\n\n")[0]
print(block)
deps = [s.split() for s in block.splitlines()[2:]]
bindings = [(0x7b, "bcmp", 0x64df9f8), (0x9f, "failed", 0x64df498),
            (0xaa, "allocate_bytes", 0x64df480), (0xc3, "memcpy", 0x64df508),
            (0xf7, ".data.rel.ro", 0x6483fb0), (0xfd, "add_overflow", 0x64df520),
            (0x104, ".data.rel.ro", 0x6483fb0), (0x10a, "mul_overflow", 0x64df870),
            (0x118, "failed", 0x64df498)]
placed = bytearray(raw)
for (off, symbol, dest), (offset, kind, value) in zip(bindings, deps, strict=True):
    assert int(offset, 16) == off and symbol in value and value.endswith("-0x0000000000000004")
    assert kind == ("R_X86_64_PC32" if symbol.startswith(".") else "R_X86_64_GOTPCREL")
    struct.pack_into("<i", placed, off, dest-(va+off+4))
matches = sum(a == b for a, b in zip(raw, target))
print("raw", matches, size, "placed differences", [i for i,(a,b) in enumerate(zip(placed,target)) if a != b])
assert placed == target and raw != target
for off in [b[0] for b in bindings]+[0x96, 0x8f, 0xd7]:
    placed[off] ^= 1
    assert placed != target
    placed[off] ^= 1
print("rejected 12 mutations")
result = dict(address=hex(va), target_sha256=o.sha(o.data), target_size=len(target),
              target_body_sha256=o.sha(target), size=size, label=label,
              source_sha256=o.sha(ext.read_bytes()), allocation_source_sha256=o.sha(source.read_bytes()),
              compiler_hex="asset.hex", raw_sha256=o.sha(raw), raw_equal=False, raw_matching=matches,
              dependencies=deps, placement=bindings, placed_equal=True, placed_sha256=o.sha(placed))
(root/"asset.hex").write_text(raw.hex()+"\n", encoding="utf-8")
(root/"asset.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
