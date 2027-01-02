# SPDX-License-Identifier: MIT
"""RE-001 #3906. Run from repository root. Static comparison only."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess as sp
import sys
import tempfile

import capstone


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


sys.path.insert(0, "tools")
from byte_progress import compare
from elf_index import sections

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path("research/work-items/RE-001-node115-upper-l1map-drop-variants/build.py")["obj_functions"]
node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise RuntimeError("Run with assertions enabled")
assert sha(image) == digest
text, = [s for s in sections(image) if s["name"] == ".text"]
delta = text["offset"] - text["address"]
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
start, end = 0x44dcd90, 0x44dcf71
caller = 0x37131a0
calls = [(0x77, "scan", 0x3c6dc40), (0x126, "gather", 0x3dbd970),
         (0x162, "collect", 0x457c740), (0x1a9, "reduce", 0x451f270)]
bounds = {start: end, caller: 0x37132f8, 0x3c6dc40: 0x3c6ddc5,
          0x3dbd970: 0x3dbda72, 0x457c740: 0x457c918, 0x451f270: 0x451f3a3}
frames = sp.check_output(["readelf", "-wf", node], text=True).splitlines()
fde = []
for a, b in bounds.items():
    line, = [l for l in frames if " FDE " in l and f"pc={a:016x}..{b:016x}" in l]
    fde.append(line)
target = image[start+delta:end+delta]
ops = list(decoder.disasm(target, start))
assert sum(i.size for i in ops) == len(target) and ops[-1].mnemonic == "ret"
assert [(i.address, i.op_str) for i in ops if i.mnemonic == "call"] == [
    (start+off-1, hex(dest)) for off, _, dest in calls]
assert _strict_all(int(i.op_str, 16) in {j.address for j in ops} for i in ops if i.mnemonic.startswith("j"))
parent = {i.address: i for i in decoder.disasm(image[caller+delta:bounds[caller]+delta], caller)}
assert parent[0x371320f].mnemonic == "call" and parent[0x371320f].op_str == hex(start)
assert parent[0x3713214].op_str == "byte ptr [rsp + 0x40], 2"
flags = "rustc +1.95.0 --edition=2021 --crate-type cdylib --emit=obj -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 -Clto=thin -Cllvm-args=-inline-threshold=100 -Csave-temps row.rs".split()
source = (here / "row.rs").read_text()


def build(code):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root / "row.rs").write_text(code)
        sp.run(flags, cwd=root, check=True)
        obj, = root.glob("row.row.*.rcgu.o")
        return extract(obj, "^project$")["project"]


def place(raw, rel):
    result = bytearray(raw)
    assert len(rel) == len(calls)
    for r, (off, name, dest) in zip(rel, calls):
        assert (r["offset"], r["kind"], r["width"], r["addend"]) == (off, 4, 4, -4)
        assert r["symbol"].startswith(f".text._ZN3row{len(name)}{name}17h")
        assert raw[off-1:off+4] == bytes.fromhex("e800000000")
        struct.pack_into("<i", result, off, dest+r["addend"]-(start+off))
    return bytes(result)


raw, rel = build(source)
assert (raw, rel) == build(source)
placed = place(raw, rel)
stats = compare(raw, target, rel)
assert stats["relocation_qualified"] and placed == target
bad = source.replace("other: [u64; 3]", "other: [u64; 4]")
wrong, wr = build(bad)
assert len(wrong) == len(raw)
mismatch = compare(wrong, target, wr)
assert not mismatch["relocation_qualified"]
masked = {k for off, _, _ in calls for k in range(off, off+4)}
for pos in range(len(target)):
    corrupt = bytearray(target)
    corrupt[pos] ^= 1
    assert compare(raw, corrupt, rel)["relocation_qualified"] == (pos in masked)
    assert placed != corrupt
record = dict(target_sha256=digest, start=start, end=end, source_sha256=sha(source.encode()),
              compiler=flags, fdes=fde, calls=calls, relocations=rel, comparison=stats,
              raw_sha256=sha(raw), target_body_sha256=sha(target), placed_sha256=sha(placed),
              target_hex=target.hex(), builds=2, placed_equal_bytes=len(placed),
              corruptions_rejected=len(target), moved_mode=dict(raw_hex=wrong.hex(), comparison=mismatch),
              instructions=[f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip()
                            for i in [parent[0x371320f], parent[0x3713214], *ops]])
path = str(here / "records.json")
window = dict(id="node115-foundation-row-project-44dcd90", target="node115", component="foundation",
              label="Map key and collect tree via scan or selected keys (0x44dcd90)",
              source_kind="Rust 1.95.0 ThinLTO unplaced compiler section", start=start, end=end,
              target_body_sha256=sha(target), evidence=path, boundary_basis="readelf FDE and complete project symbol",
              source=dict(path=str(here / "body.bin"), encoding="binary", offset=0, length=len(raw),
                          body_sha256=sha(raw)), relocations=dict(path=path, pointer=["relocations"]))
outputs = {"body.bin": raw, "records.json": (json.dumps(record, indent=2)+"\n").encode(),
           "proposal.json": (json.dumps(dict(schema_version=1, windows=[window]), indent=2)+"\n").encode()}
for name, data in outputs.items():
    if sys.argv[1:] == ["--emit"]:
        (here / name).write_bytes(data)
    else:
        assert (here / name).read_bytes() == data
print("RE-001 #3906 node #115", digest, "Capstone", capstone.__version__)
print("two builds identical, raw", stats["raw_equal_bytes"], "placed", len(placed), "of", len(target))
print("mode +0xe8 differing offsets", mismatch["non_relocation_difference_offsets"])
print("rejected", len(target), "individual low-bit flips including", len(masked), "call field bytes")
