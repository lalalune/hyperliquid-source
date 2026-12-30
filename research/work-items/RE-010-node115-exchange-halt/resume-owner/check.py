"""Compare the exchange resolver and both external lookups offline."""
from pathlib import Path
import runpy
import sys
import subprocess
import json

here = Path(__file__).resolve().parent
prior = here.parent/"resume-resolve"
ctx = runpy.run_path(str(prior/"check.py"))
o = ctx["o"]
root = o.root
ext = root/"ext.rs"
base = (o.base/"hip3_check.rs").read_text(encoding="utf-8")
boundary = base[base.index("#[repr(u16)]"):base.index("#[repr(C)]")]
ext.write_text(ext.read_text(encoding="utf-8")+boundary+(o.src/"resume_lookup.rs").read_text(encoding="utf-8"), encoding="utf-8")
src = root/"hip3_check.rs"
original = src.read_text(encoding="utf-8")
wrapper = original[original.index("fn resume_coin("):].replace(
    "resolve_asset(&exchange.chs", "resolve_owned_asset(exchange").replace(
    "LookupError::TooLong =>", "LookupError::ReservedZero(_) | LookupError::Reserve(_) => unreachable!(),\n                LookupError::TooLong =>")
wrapper = wrapper.replace("fn main() {", "fn main() { core::hint::black_box(resolve_owned_asset as *const ());")
src.write_text(original.split("// Resume arm after admission.")[0]+(o.src/"resume_owner.rs").read_text(encoding="utf-8")+wrapper, encoding="utf-8")
for path in [ext, src]:
    print(path.name, o.sha(path.read_bytes()))
o.run(*o.flags, "--crate-type=rlib", ext, "--emit=link,obj", "--out-dir", root)
args = [*o.flags, "--extern", f"ext={root}/libext.rlib", src]
o.run(*args, "--emit=obj", "-o", root/"owner.o")
o.run(*args, "-o", root/"new")
got = subprocess.run([root/"new"], input=b"".join(ctx["inputs"]), capture_output=True, check=True).stdout
assert got == b"".join(ctx["expected"])
print("owner", len(ctx["inputs"]), o.sha(got))

# Explicit binding hypotheses, independent of the compared displacement bytes.
import struct
import re
placements = [
    (0x74, "bcmp", 0x64df9f8), (0x93, "4drop", 0x44e0810),
    (0xc3, ".rodata", 0x7d3212), (0xca, ".data.rel.ro", 0x648c5f8),
    (0xd1, ".data.rel.ro", 0x648b990), (0xdf, "unwrap_failed", 0x64df6a0),
    (0xec, "4drop", 0x44e0810), (0xf4, "_Unwind_Resume", 0x63f0a50),
    (0xfa, "panic_in_cleanup", 0x64df4c0)]
for slot, fn in [(0x64df6a0, 0x1680c30), (0x64df4c0, 0x1680cab)]:
    line, = re.findall(f"^{slot:016x} .*", ctx["rel"], re.M)
    assert line.split()[2:] == ["R_X86_64_RELATIVE", f"{fn:x}"]
    print(line)
bodies = []
for va, token, path in [(0x2c4faf0, "resolve_owned_asset", src),
                         (0x446af70, "named_row", ext), (0x421a8b0, "named_asset", ext)]:
    obj = root/("ext.o" if path == ext else "owner.o")
    row, = [s.split() for s in o.run("objdump", "-h", obj).splitlines()
            if ".text." in s and token in s]
    label, size, start = row[1], int(row[2], 16), int(row[5], 16)
    raw = obj.read_bytes()[start:start+size]
    target, _ = o.body(va)
    block = o.run("objdump", "-r", obj).split("RELOCATION RECORDS FOR ["+label+"]:")[1].split("\n\n")[0]
    deps = [s.split() for s in block.splitlines()[2:]]
    print(token, size, len(target), "target", target.hex())
    (root/(token+".hex")).write_text(raw.hex()+"\n", encoding="utf-8")
    result = dict(address=hex(va), target_sha256=o.sha(o.data), target_size=len(target),
                  target_body_sha256=o.sha(target), size=size, label=label,
                  source_sha256=o.sha(path.read_bytes()), compiler_hex=token+".hex",
                  raw_sha256=o.sha(raw), raw_equal=raw == target, placement=None, dependencies=deps)
    if token == "named_row":
        placed = bytearray(raw)
        for (off, symbol, dest), (offset, kind, value) in zip(placements, deps, strict=True):
            assert off == int(offset, 16) and symbol in value and value.endswith("-0x0000000000000004")
            struct.pack_into("<i", placed, off, dest-(va+off+4))
        print("row differences", [i for i,(a,b) in enumerate(zip(placed,target)) if a != b])
        assert placed == target
        result.update(placement=placements, placed_equal=True,
                      raw_matching=sum(a==b for a,b in zip(raw,target)))
        for off, _, _ in placements:
            placed[off] ^= 1
            assert placed != target
            placed[off] ^= 1
        print("rejected nine displacement mutations")
    elif token == "resolve_owned_asset":
        assert raw.count(bytes.fromhex("3da2010000")) == 2
        assert [next(k for k in ("named_row", "named_asset") if k in v)
                for _, _, v in deps if "named_" in v] == ["named_row", "named_asset"]
    else:
        assert bytes.fromhex("66c700a201") in raw
    bodies.append(result)
(root/"bodies.json").write_text(json.dumps(bodies, indent=2)+"\n", encoding="utf-8")
