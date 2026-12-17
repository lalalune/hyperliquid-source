"""Bind the Rust collector's ELF unwind records to both authenticated FDEs."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import re007_oracle_sum_115 as t
from fde_extents import uleb

if not __debug__ or len(sys.argv) != 2:
    raise SystemExit("need assertions and exactly one primary object")
obj = Path(sys.argv[1])
blob = obj.read_bytes()
sections = t.sections(blob)
image = t.load_image()
cies, records = t.eh_frame_records(image.blob, image.sections)
relative = image.relative()
print("RE-007 #115", t.SHA256)


def section(name):
    row, = [r for r in sections if r["name"] == name]
    return blob[row["offset"]:row["offset"]+row["size"]]


def relocs(name):
    lines = subprocess.check_output(["objdump", "-r", "-j", name, str(obj)], text=True)
    for line in lines.splitlines():
        if "R_X86_64_" in line:
            off, kind, key = line.split()
            yield int(off, 16), kind, key


def read(va, size):
    pos = image.offset(va)
    return image.blob[pos:pos+size]


def table(data):
    assert data[:3] == bytes.fromhex("ffff01")
    size, pos = uleb(data, 3, len(data))
    assert pos+size == len(data)
    rows = []
    while pos < len(data):
        fields = []
        for _ in range(4):
            value, pos = uleb(data, pos, len(data))
            fields.append(value)
        rows.append(tuple(fields))
    return rows


text, = [r["name"] for r in sections if r["name"].startswith(".text.") and "collect_rows" in r["name"]]
assert section(text) == (Path(__file__).resolve().parents[1]/"filtered-vector/collector.bin").read_bytes()
ls = ".gcc_except_table." + text.removeprefix(".text.")
lsda = section(ls)
assert not list(relocs(ls))
assert table(lsda) == [(0,191,0,0), (191,51,332,0), (242,127,0,0)]
frame = section(".eh_frame")
refs = {symbol: off for off, kind, symbol in relocs(".eh_frame") if kind == "R_X86_64_PC32"}
fde = refs[text]-8
cie = fde+4-int.from_bytes(frame[fde+4:fde+8], "little")
personality = "DW.ref.rust_eh_personality"
assert refs[ls] == fde+17 and refs[personality] == cie+19
assert list(relocs(".data."+personality)) == [(0,"R_X86_64_64","rust_eh_personality")]
print("PC32", [(hex(refs[k]), k) for k in [text, ls, personality]])
for off, length in [(cie,32), (fde,84)]:
    assert int.from_bytes(frame[off:off+4], "little")+4 == length
    print("source", hex(off), frame[off:off+length].hex())
print("source LSDA", lsda.hex(), table(lsda))


def bind(data, off, addr, dest):
    assert data[off:off+4] == bytes(4)
    struct.pack_into("<i", data, off, dest-addr-off)


def verify(source, target):
    assert source == target
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        assert source != bad
    print("verified", len(target), hashlib.sha256(target).hexdigest(), target.hex())


seen = set()
for start in [0x5b90730, 0x5b918f0]:
    r, = [row for row in records if row["start"] == start]
    assert r["end"]-start == 369
    c, f, l = r["cie"], r["fde"], r["lsda"]
    print({key:hex(value) for key,value in r.items()})
    if c not in seen:
        slot = cies[c]["personality_slot"]
        print("personality slot and RELATIVE", hex(slot), hex(relative[slot]))
        placed = bytearray(frame[cie:cie+32])
        bind(placed, 19, c, slot)
        verify(placed, read(c,32))
        seen.add(c)
    placed = bytearray(frame[fde:fde+84])
    struct.pack_into("<I", placed, 4, f+4-c)
    bind(placed, 8, f, start)
    bind(placed, 17, f, l)
    verify(placed, read(f,84))
    verify(lsda, read(l,len(lsda)))
    for off, kind, name in relocs(text):
        site = start + off - (1 if kind == "R_X86_64_PLT32" else 2)
        pad, = [p for a,n,p,_ in table(lsda) if a <= site-start < a+n]
        assert bool(pad) == (off in [0xc6,0xee])
        print("call", hex(site), read(site,start+off+4-site).hex(), "pad", hex(start+pad) if pad else "-")
    print("cleanup", hex(start+332), read(start+332,37).hex())
assert len(seen) == 1

# Identical tables at different VAs must still have distinct references.
for start, wrong in [(0x5b90730, 0x3f9ab4), (0x5b918f0, 0x3f9950)]:
    r, = [row for row in records if row["start"] == start]
    f = r["fde"]
    bad = bytearray(read(f,84))
    struct.pack_into("<i", bad, 17, wrong-f-17)
    assert read(wrong,20) == lsda and bad != read(f,84)
    print("rejected exchanged LSDA", hex(f), hex(wrong))

# Keep the same three contiguous intervals but move reserve out of cleanup.
bad = bytearray(lsda)
bad[11] -= 5
bad[15] -= 5
bad[17:18] = bytes([132,1])
bad[3] += 1
assert table(bad) == [(0,191,0,0), (191,46,332,0), (237,132,0,0)]
assert not any(a <= 237 < a+n and p for a,n,p,_ in table(bad))
print("lost reserve cleanup", bad.hex(), table(bad))
