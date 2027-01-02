# SPDX-License-Identifier: MIT
"""RE-001 #3906. From the repository root, with assertions enabled."""
import hashlib
import json
import mmap
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone

if not __debug__:
    raise RuntimeError("assertions required")
sys.path.insert(0, "tools")
from byte_progress import compare

packet = Path(__file__).resolve().parent
work = Path("work/i3906-pair-a")
work.mkdir(exist_ok=True, parents=True)
os.environ["TMPDIR"] = str(work.resolve())
reader = Path("research/work-items/RE-001-node115-upper-l1map-drop-variants/build.py")
extract = runpy.run_path(str(reader))["obj_functions"]
node = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda data: hashlib.sha256(data).hexdigest()
with node.open("rb") as f:
    image = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
if not (sha(image) == digest):
    raise AssertionError()
print("RE-001-node115-i3906-pair-a #115", digest)
print("Python", sys.version.split()[0], "Capstone", capstone.__version__)
rustc = ["rustc", "+1.95.0"]
version = subprocess.check_output(rustc + ["-vV"], text=True)
if not ("59807616e1fa2540724bfbac14d7976d7e4a3860" in version):
    raise AssertionError()
print(version.strip())
flags = rustc + ("--edition=2021 --crate-type=cdylib --emit=obj -Copt-level=3 "
                 "-Coverflow-checks=yes -Ccodegen-units=8 -Clto=thin -Csave-temps "
                 "-Csymbol-mangling-version=v0 probe.rs").split()
print(" ".join(flags))

# Pinned ELF section coordinates from readelf -SW. Verify against section headers.
sh = struct.unpack_from("<Q", image, 40)[0]
def section(index):
    return struct.unpack_from("<QQQ", image, sh + index * 64 + 16)

hdr, _, _ = section(13)
base, offset, size = section(15)
if not (section(13) == (0xb9ea40, 0xb9ea40, 0x108494)):
    raise AssertionError()
if not (section(14) == (0xca6ed8, 0xca6ed8, 0x77137c)):
    raise AssertionError()
if not ((base, offset, size) == (0x1419300, 0x1418300, 0x4fd7700)):
    raise AssertionError()
delta = base - offset
if not (image[hdr:hdr+4] == bytes.fromhex("011b033b")):
    raise AssertionError()
i32 = lambda pos: struct.unpack_from("<i", image, pos)[0]
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
frames = {}
def decode(start, stop):
    lo, hi = 0, i32(hdr + 8)
    while lo < hi:
        m = (lo + hi) // 2
        if hdr + i32(hdr + 12 + 8*m) < start:
            lo = m + 1
        else:
            hi = m
    index = hdr + 12 + 8*lo
    if not (hdr + i32(index) == start):
        raise AssertionError()
    p = hdr + i32(index+4)
    cie = p + 4 - i32(p+4)
    if not (0xca6ed8 <= cie < p < 0x1418254):
        raise AssertionError()
    if not (i32(cie+4) == 0):
        raise AssertionError()
    # The two CIEs use R = 0x1b (signed 4-byte PC-relative).
    c = image[cie:cie+4+i32(cie)]
    if not (c[8:16] == b"\x01zR\0\x01\x78\x10\x01" and c[16] == 27 or (
        c[8:14] == b"\x01zPLR\0" and c[24] == 27)):
        raise AssertionError()
    if not (p + 8 + i32(p+8) == start and start+i32(p+12) == stop):
        raise AssertionError()
    if not (base <= start < stop <= base+size):
        raise AssertionError()
    body = image[start-delta:stop-delta]
    ops = {i.address: i for i in cs.disasm(body, start)}
    if not (sum(i.size for i in ops.values()) == len(body)):
        raise AssertionError()
    for i in ops.values():
        if i.mnemonic.startswith("j") and i.op_str.startswith("0x"):
            if not (int(i.op_str, 16) in ops):
                raise AssertionError()
    frames[hex(start)] = dict(end=hex(stop), file_offset=hex(start-delta), sha256=sha(body),
                              fde=hex(p), fde_hex=image[p:p+4+i32(p)].hex(), cie_hex=c.hex())
    return body, ops

def listing(ops):
    return [f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip() for i in ops]

fold, insert, vacant = 0x3d3a190, 0x3900ef0, 0x3706460
targets = {s: decode(s, e) for s, e in [(fold, 0x3d3a231), (insert, 0x3901069), (vacant, 0x370657d)]}
_, parent = decode(0x44dcd90, 0x44dcf71)
_, collector = decode(0x457c740, 0x457c918)
for ops, site, dest in [(parent, 0x44dcef1, 0x457c740), (collector, 0x457c85b, fold)]:
    if not ((ops[site].mnemonic, ops[site].op_str) == ("call", hex(dest))):
        raise AssertionError()
source = (packet/"probe.rs").read_text()

def build(code):
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        d = Path(tmp)
        (d / "probe.rs").write_text(code)
        subprocess.run(flags, cwd=d, check=True)
        funcs = {}
        for obj in sorted(d.glob("probe.probe.*.rcgu.o")):
            for name, pair in extract(obj, ".").items():
                if not (name not in funcs):
                    raise AssertionError()
                funcs[name] = pair
        wrapper, refs = funcs["fold"]
        if not (wrapper == b"\xe9" + bytes(4) and len(refs) == 1):
            raise AssertionError()
        chain = {}
        name = refs[0]["symbol"]
        for va, marker in [(fold, "8IntoIter"), (insert, "6insert"), (vacant, "12insert_entry")]:
            body, rel = funcs[name]
            if not (marker in name and "4Rank" in name):
                raise AssertionError()
            chain[va] = name, body, rel
            if va != vacant:
                edge, = [r for r in rel if r["kind"] == 4 and r["symbol"] in funcs]
                if not (body[edge["offset"]-1] == 0xe8):
                    raise AssertionError()
                name = edge["symbol"]
        return chain

chain = build(source)
if not (chain == build(source)):
    raise AssertionError()
bad = build(source.replace("[u8; 20]", "[u8; 19]"))
print("Two fresh builds agree on three whole Rust symbols and relocation lists.")

# Find the callee independently. Any qualified match must contain this entire
# prefix, since the first relocation is later than byte 63.
def find(raw, rel):
    if not (min(r["offset"] for r in rel) >= 64):
        raise AssertionError()
    pos, hits = offset, []
    while (pos := image.find(raw[:64], pos, offset+size)) != -1:
        end = pos + len(raw)
        if end <= offset+size and compare(raw, image[pos:end], rel)["relocation_qualified"]:
            hits.append(pos+delta)
        pos += 1
    return hits

if not (find(*chain[insert][1:]) == [insert]):
    raise AssertionError()
if not (insert not in find(*bad[insert][1:])):
    raise AssertionError()
print("Only qualified insertion in .text:", hex(insert))
records = {}
for va, (name, raw, rel) in chain.items():
    target, ops = targets[va]
    result = compare(raw, target, rel)
    if not (result["relocation_qualified"]):
        raise AssertionError()
    operands = []
    for r in rel:
        off = r["offset"]
        if not (r["addend"] == -4 and r["width"] == 4 and raw[off:off+4] == bytes(4)):
            raise AssertionError()
        ins, = [i for i in ops.values() if i.address+i.size == va+off+4]
        if not (ins.mnemonic in ("call", "lea")):
            raise AssertionError()
        dest = va+off+4+i32(va+off-delta)
        operands.append(hex(dest))
    records[hex(va)] = dict(symbol=name, raw_hex=raw.hex(), target_hex=target.hex(),
                            relocations=rel, observed_destinations=operands, comparison=result,
                            instructions=listing(ops.values()))
    print(hex(va), result["raw_equal_bytes"], "/", len(raw), "raw,",
          result["non_relocation_bytes"], "outside fields, all equal")
if not (records[hex(fold)]["observed_destinations"] == ["0x3900ef0","0x64df4a0","0x64df4a0","0x63f0a50"]):
    raise AssertionError()
if not (records[hex(insert)]["observed_destinations"] == ["0x64dfb50", "0x3706460"]):
    raise AssertionError()
for a, b, off in [(fold, insert, 75), (insert, vacant, 336)]:
    name, raw, rel = chain[a]
    row, = [r for r in rel if r["offset"] == off]
    if not (row["kind"] == 4 and row["symbol"] == chain[b][0]):
        raise AssertionError()
    if not (targets[a][1][a+off-1].op_str == hex(b)):
        raise AssertionError()
    if not (struct.pack("<i", b-4-(a+off)) == targets[a][0][off:off+4]):
        raise AssertionError()
    print("same-build call", hex(a+off-1), "->", hex(b))

# The collector supplies the same release slot and unwind destination.
if not (collector[0x457c7e8].bytes[:3] == bytes.fromhex("4c8b2d")):
    raise AssertionError()
release = 0x457c7ef + i32(0x457c7eb-delta)
resume = int(collector[0x457c90d].op_str, 16)
if not ((release, resume) == (0x64df4a0, 0x63f0a50)):
    raise AssertionError()
_, raw, rel = chain[fold]
placed = bytearray(raw)
assignments = {chain[insert][0]:insert, "_rjem_sdallocx":release, "_Unwind_Resume":resume}
for r in rel:
    p = r["offset"]
    struct.pack_into("<i", placed, p, assignments[r["symbol"]]-4-(fold+p))
if not (placed == targets[fold][0]):
    raise AssertionError()
if not (image[resume-delta:resume-delta+2] == bytes.fromhex("ff25")):
    raise AssertionError()
if not (resume+6+i32(resume+2-delta) == 0x64ee178):
    raise AssertionError()
wanted = {"00000000064df4a0": "635de30", "00000000064dfb50": "memcmp@GLIBC_2.2.5",
          "00000000064ee178": "_Unwind_Resume@GCC_3.0"}
with subprocess.Popen(["readelf", "-rW", node], stdout=subprocess.PIPE, text=True) as proc:
    dynamic = {line[:16]: line.split() for line in proc.stdout if line[:16] in wanted}
    if not (proc.wait() == 0):
        raise AssertionError()
if not (all(token in dynamic[key] for key, token in wanted.items())):
    raise AssertionError()
if not (dynamic["00000000064df4a0"][2] == "R_X86_64_RELATIVE"):
    raise AssertionError()
print("Release slot, memcmp import and unwind PLT verified.")
if not (bad[fold][1] == raw):
    raise AssertionError()
control = compare(bad[insert][1], targets[insert][0], bad[insert][2])
if not (control["non_relocation_difference_offsets"] == [183]):
    raise AssertionError()
for k in range(75, 79):
    corrupt = bytearray(placed)
    corrupt[k] ^= 1
    if not (compare(raw, corrupt, rel)["relocation_qualified"]):
        raise AssertionError()
    if not (fold+79+struct.unpack_from("<i", corrupt, 75)[0] != insert):
        raise AssertionError()
print("161/161 placed. Rejected four masked call-byte flips. 19-byte suffix fails insert +0xb7.")
prior = Path("research/work-items/RE-011-i3922-evm-rpc-server-macro/records.json")
old = json.loads(prior.read_bytes())["records"][103]
if not (old["start"] == fold and old["target_body_sha256"] == sha(placed)):
    raise AssertionError()
edge = old["relocations"][0]
if not (edge["target"] == insert and edge["result"] == "differs" and "hashbrown" in edge["symbol"]):
    raise AssertionError()
out = dict(target_sha256=digest, compiler=flags, builds=2, frames=frames, records=records,
           dynamic=dynamic, qualified_insert_hits=[hex(insert)], rejected_call_offsets=list(range(75, 79)),
           totals=dict(windows=3, raw_equal=0, qualified_only=3, unmatched=0,
                       bytes=sum(len(row[1]) for row in chain.values()),
                       raw_bytes=sum(row["comparison"]["raw_equal_bytes"] for row in records.values())),
           inputs={str(p):sha(p.read_bytes()) for p in [reader, prior, Path("tools/byte_progress.py")]},
           source_sha256=sha(source.encode()), previous_edge=edge, placed_fold_hex=placed.hex(),
           caller=listing([parent[0x44dcef1], *collector.values()]),
           suffix19=dict(fold_hex=bad[fold][1].hex(), insert_hex=bad[insert][1].hex(),
                         insert_relocations=bad[insert][2], comparison=control))
data = (json.dumps(out, indent=2)+"\n").encode()
if sys.argv[1:] == ["--emit"]:
    (packet/"records.json").write_bytes(data)
else:
    if not (not sys.argv[1:] and data == (packet/"records.json").read_bytes()):
        raise AssertionError()
print("PASS records.json", sha(data))
