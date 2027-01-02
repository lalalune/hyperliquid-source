"""Compare complete tree iteration helpers, their locations and unwrap boundary."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

import capstone

sys.path.insert(0, "tools")
import re007_oracle_sum_115 as t

if not __debug__:
    raise SystemExit("assertions required")
out = Path(sys.argv[1])
image = t.load_image()
rel = image.relative()
print("RE-007 #115", t.SHA256, "capstone", capstone.__version__)


def read(va, n):
    pos = image.offset(va)
    return image.blob[pos:pos+n]


def body(va):
    start, end = image.exact_fde(va)
    assert start == va
    return read(start, end-start)


class Object:
    def __init__(self, pattern):
        self.path, = sorted(out.glob(pattern))
        blob = self.path.read_bytes()
        self.data = {r["name"]: blob[r["offset"]:r["offset"]+r["size"]]
                     for r in t.sections(blob)}

    def find(self, text):
        name, = [k for k in self.data if k.startswith(".text.") and text in k]
        return name

    def fields(self, name):
        lines = subprocess.check_output(["objdump", "-r", "-j", name, self.path], text=True)
        for row in lines.splitlines():
            if "R_X86_64_" in row:
                offset, kind, sym = row.split()
                print(name, row)
                yield int(offset, 16), kind, sym


def place(obj, name, va, destinations):
    source = obj.data[name]
    target = body(va)
    print("FDE", hex(va), hex(va+len(target)), "source", source.hex(), "target", target.hex())
    assert len(source) == len(target)
    linked = bytearray(source)
    symbols = []
    for (off, kind, sym), dest in zip(obj.fields(name), destinations, strict=True):
        assert sym.endswith("-0x0000000000000004")
        assert source[off:off+4] == bytes(4)
        assert kind == ("R_X86_64_GOTPCREL" if dest in
                        (0x64df830, 0x64df730) else "R_X86_64_PC32")
        struct.pack_into("<i", linked, off, dest-va-off-4)
        symbols.append(sym.split("-")[0])
    assert linked == target and source != target
    print("matched", len(target), hashlib.sha256(target).hexdigest())
    return symbols


probe = Object("probe.probe.*rcgu.o")
core = Object("probe.core-*.rcgu.o")
keys = Object("probe.libkeys.*rcgu.o")
print("unmatched Walk::next size", len(keys.data[keys.find("Walk")]))
# The probe takes the three function pointers in explicit source order.
refs = list(probe.fields(probe.find("probe4main")))
assert len(refs) == 4 and "Walk" in refs[-1][2]
inner, outer, second = 0x5139a50, 0x51356d0, 0x5137810
locations = [0x64a3718, 0x64a2068]
unwrap = 0x64df830
assert rel[unwrap] == 0x1680c10
for (_, kind, ref), va in zip(refs[:3], [inner, outer, second], strict=True):
    name = ref.split("-")[0]
    assert kind == "R_X86_64_PC32" and "btree..map..Iter" in name
    symbols = place(probe, name, va, [locations[0], unwrap, locations[1], unwrap])
    assert symbols[1] == symbols[3] and symbols[1].endswith("option13unwrap_failed")
    for name, dest in zip(symbols[::2], locations, strict=True):
        pointer, = probe.fields(name)
        assert pointer == (0, "R_X86_64_64", ".rodata.str1.1")
        data = probe.data[name]
        assert len(data) == 24 and data == read(dest, 24)
        path = probe.data[pointer[2]]
        assert len(path) == struct.unpack_from("<Q", data, 8)[0]+1
        assert rel[dest] == 0x43a956 and path == read(rel[dest], len(path))
        print("location", hex(dest), data.hex(), hex(rel[dest]), path)

msg, panic = place(core, core.find(symbols[1]), rel[unwrap], [0x46e992, 0x64df730])
assert panic.endswith("panicking5panic") and rel[0x64df730] == 0x1680e60
assert core.data[msg] == read(0x46e992, 43)
print("unwrap", hex(rel[unwrap]), core.data[msg], "panic", hex(rel[0x64df730]))

decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for va in (0x5ab8240, 0x5ab8bd0, *t.FILTERED_WALKERS):
    raw = body(va)
    code = list(decoder.disasm(raw, va))
    assert sum(i.size for i in code) == len(raw)
    calls = []
    for ins in code:
        if ins.mnemonic == "call":
            dest = t.direct_call_target(ins.address, bytes(ins.bytes))
            print(hex(va), hex(ins.address), ins.bytes.hex(), hex(dest))
            calls.append(dest)
    expected = [inner, outer, inner]
    if va not in t.FILTERED_WALKERS:
        expected += [outer, inner, second, outer, second, outer, second]
    assert calls == expected

# Same extent, different stride. Rebind the PC-relative edges for the other VA.
wrong = bytearray(body(second))
for off in (0x1fb, 0x201, 0x20a, 0x210):
    disp, = struct.unpack_from("<i", wrong, off)
    struct.pack_into("<i", wrong, off, disp+second-inner)
diffs = [hex(i) for i, (a,b) in enumerate(zip(wrong, body(inner), strict=True)) if a != b]
assert diffs
print("wrong stride rejected after rebinding", diffs)
assert read(locations[0], 24) != read(locations[1], 24)
print("swapped panic location rejected despite common path")
