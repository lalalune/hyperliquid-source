# SPDX-License-Identifier: MIT
"""Static only. Build a diagnostic model with retained linker relocations."""
import hashlib
import io
import mmap
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
here = Path(__file__).resolve().parent
root = Path(sys.argv[1])
rust = ["rustup", "run", "1.95.0", "rustc"]
print(subprocess.check_output(rust + ["--version"], text=True).strip(), elftools.__version__)
source = (here / "probe.rs").read_text(encoding="utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(text, linked=True):
    opts = (["--emit=link", "-C", "linker=rust-lld", "-C", "link-arg=--emit-relocs",
             "-C", "link-arg=--threads=1", "-C", "lto=thin"] if linked else ["--emit=obj"])
    cmd = rust + ["--crate-type", "cdylib", "-O", "--target", "x86_64-unknown-linux-gnu",
                  "-Cpanic=abort", "-Ccodegen-units=1", *opts, "probe.rs"]
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "probe.rs").write_text(text, encoding="utf-8")
        subprocess.run(cmd, cwd=d, env=dict(os.environ, TMPDIR=d), check=True)
        data = (Path(d) / ("libprobe.so" if linked else "probe.o")).read_bytes()
    print(" ".join(cmd), sha(text.encode()), sha(data))
    return data


def read(e, a, n):
    off, = e.address_offsets(a, n)
    e.stream.seek(off)
    return e.stream.read(n)


def relative(e, a):
    sec = e.get_section_by_name(".rela.dyn")
    off, = e.address_offsets(sec["sh_addr"], sec["sh_size"])
    e.stream.seek(off)
    data = e.stream.read(sec["sh_size"])
    value, = [v for p, k, v in struct.iter_unpack("<QQq", data) if p == a and k == 8]
    print("RELATIVE", hex(a), hex(value))
    return value


def dest(e, a):
    return a + 4 + struct.unpack("<i", read(e, a, 4))[0]


def frame(a, n):
    h = node.get_section_by_name(".eh_frame_hdr")
    base = h["sh_addr"]
    assert read(node, base, 4) == bytes.fromhex("011b033b")
    row, = [f for p, f in struct.iter_unpack("<ii", h.data()[12:]) if base+p == a]
    f = base + row
    size, back, delta, length = struct.unpack("<IIiI", read(node, f, 16))
    assert (f+8+delta, length) == (a, n)
    print("FDE", hex(f), read(node, f, size+4).hex(), hex(a), n)


def compare(label, old, new, offsets):
    assert len(old) == len(new)
    fields = {i for off in offsets for i in range(off, off+4)}
    diff = [i for i, (x, y) in enumerate(zip(old, new)) if x != y]
    assert set(diff) <= fields and len(fields) == 4*len(offsets)
    print(label, "raw", len(old)-len(diff), "/", len(old), "diff", diff,
          "outside", len(old)-len(fields), "fields", offsets)
    print("node", old.hex(), "candidate", new.hex())


file = (root / "artifacts/node/115/hl-node").open("rb")
with mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as mm:
    digest = sha(mm)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
node = ELFFile(file)
start = 0x47613c0
body = read(node, start, 100)
fields = [15, 27, 47, 69, 81, 91]
if sys.argv[2] == "baseline":
    for name, pos in [("RE-002-node115-harness-rematch-01/bodies.bin", 78688),
                      ("RE-006-i3911-transport-scope-placement/placed.bin", 10361)]:
        with (root / "research/work-items" / name).open("rb") as stream:
            stream.seek(pos)
            old = stream.read(100)
        compare(name, body, old, fields)
    assert old == body
    obj = ELFFile(io.BytesIO(build(source, False)))
    compare("object", body, obj.get_section_by_name(".text.invalid_length").data(), fields)
    method, = [s.data() for s in obj.iter_sections() if s.name.startswith(".text.") and "describe" in s.name]
    assert len(method) == 19
    print("object terminal", method.hex(), "node", read(node, 0x5c4f180, 23).hex())
    sys.exit()
assert sys.argv[2] == "linked"


def match(e, addr, target, n, name, expected):
    sym, = [s for s in e.get_section_by_name(".symtab").iter_symbols()
            if s["st_value"] == addr and s["st_info"]["type"] == "STT_FUNC"]
    assert name in sym.name and sym["st_size"] == n
    frame(target, n)
    rel = [(r["r_offset"]-addr, r["r_info_type"]) for r in
           e.get_section_by_name(".rela.text").iter_relocations() if addr <= r["r_offset"] < addr+n]
    assert rel == expected
    print(sym.name, hex(addr), "RELA", rel)
    compare(name, read(node, target, n), read(e, addr, n), [p for p, k in rel])


def trace(binary, kind):
    e = ELFFile(io.BytesIO(binary))
    entry, = e.get_section_by_name(".symtab").get_symbol_by_name("invalid_length")
    a = entry["st_value"]
    match(e, a, start, 100, "invalid_length", list(zip(fields, [2, 2, 9, 2, 2, 4])))
    edges = [[dest(image, base+i) for i in fields] for image, base in [(node, start), (e, a)]]
    print("node and model", [[hex(v) for v in row] for row in edges])
    assert edges[0] == [0x6496320, 0x6496330, 0x64df6c8, 0x4785e10, 0x44a7ff, 0x4761680]
    desc, table, got, adapter, template, sink = edges[1]
    assert read(e, desc+8, 8) == read(node, edges[0][0]+8, 8) == struct.pack("<Q", 33)
    text = read(e, relative(e, desc), 33)
    original = read(node, relative(node, edges[0][0]), 33)
    print(text, original)
    assert original == b"struct AlertConfig with 1 element"
    if text != original:
        assert kind == "wrong" and text == b"struct OtherConfig with 1 element"
        print("REJECT descriptor despite equal non-relocation code")
        return
    assert kind != "wrong"
    assert read(e, table, 24) == read(node, edges[0][1], 24) == struct.pack("<QQQ", 0, 16, 8)
    assert read(e, template, 31) == read(node, edges[0][4], 31)
    print("table prefix", read(e, table, 24).hex(), "template", read(e, template, 31).hex())
    match(e, adapter, edges[0][3], 16, "Display", [])
    match(e, relative(e, table+24), relative(node, edges[0][1]+24), 23, "describe", [])
    num, target = relative(e, got), relative(node, edges[0][2])
    assert target == 0x1689420
    match(e, num, target, 266, kind+"NtB9_7Display", [(20, 2), (255, 9)])
    digits = read(e, dest(e, num+20), 200)
    assert digits == read(node, dest(node, target+20), 200) == b"".join(b"%02d"%i for i in range(100))
    print("digit pairs", sha(digits))
    pad = relative(e, dest(e, num+255))
    other = relative(node, dest(node, target+255))
    assert other == 0x167e9d0
    match(e, pad, other, 1265, "pad_integral",
          [(138, 4), (235, 9), (290, 2), (316, 2), (893, 2), (981, 4), (1144, 4)])
    print("unmatched sink", hex(sink), read(e, sink, 6).hex(), hex(edges[0][-1]))
    assert read(e, sink, 6) != read(node, edges[0][-1], 6)


# Limit the file check to direct RIP references in the two save bodies
# and the diagnostic. Validate the positive receiver-side control too.
print("capstone", capstone.__version__)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
loc = 0x64b6f68
path = b"net_utils/src/rate_limiter.rs"
assert read(node, relative(node, loc), len(path)) == path
assert read(node, loc+8, 16) == struct.pack("<QII", len(path), 131, 20)
for a, n in [(0x4773b90, 862), (0x4783f20, 518), (start, 100)]:
    frame(a, n)
    code = list(decoder.disasm(read(node, a, n), a))
    assert sum(i.size for i in code) == n
    refs = {i.address: i.address+i.size+op.mem.disp for i in code for op in i.operands
            if op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP}
    print("RIP", hex(a), [(hex(k), hex(v)) for k, v in refs.items()])
    assert loc not in refs.values()
    if a != start:
        site = 0x4773cf9 if a == 0x4773b90 else 0x4783f74
        assert refs[site] == 0x7e1c4f
for site, callee in [(0x4773cde, 0x477be60), (0x4773d08, 0x4778560),
                     (0x4773d22, 0x47789c0), (0x4762aa4, start)]:
    assert read(node, site, 1) == b"\xe8" and dest(node, site+1) == callee
    print("call", hex(site), hex(callee))
assert dest(node, 0x4762504+3) == 0x7e13ab
assert read(node, 0x7e13ab, 27) == read(node, 0x7e1c4f, 27) == b"bucket_limit_mult_threshold"
assert any(i.address+i.size+op.mem.disp == loc
           for i in decoder.disasm(read(node, 0x59db700, 0x230), 0x59db700)
           for op in i.operands if op.type == capstone.CS_OP_MEM
           and op.mem.base == capstone.x86.X86_REG_RIP)
print("positive holder Location", path, "131:20")
binary = build(source)
assert binary == build(source)
trace(binary, "impj")
trace(build(source.replace("0usize", "0u64")), "impy")
trace(build(source.replace("AlertConfig", "OtherConfig")), "wrong")
