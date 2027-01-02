"""Compare compiled filtered walker call bindings before and after inlining."""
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


decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
inner, outer = 0x5139a50, 0x51356d0


def calls(raw, va):
    code = list(decoder.disasm(raw, va))
    assert sum(i.size for i in code) == len(raw)
    result = []
    for i in code:
        if i.mnemonic == "call":
            dest = t.direct_call_target(i.address, bytes(i.bytes))
            result.append(dest)
            print("call", hex(i.address), i.bytes.hex(), hex(dest))
    return result


def bind(obj):
    refs = list(obj.fields(".text.tree_probes"))
    assert len(refs) == 2
    mapping = {}
    for (_, kind, symbol), dest in zip(refs, (inner, outer), strict=True):
        assert kind == "R_X86_64_PC32" and "btree..map..Iter" in symbol
        mapping[symbol] = dest
        name = ".text." + symbol.split("-")[0]
        place(obj, name, dest, [0x64a3718, 0x64df830, 0x64a2068, 0x64df830])
    name = obj.find("Walk")
    raw = obj.data[name]
    fields = list(obj.fields(name))
    print("raw walker", len(raw), raw.hex())
    return raw, fields, mapping


def link(raw, fields, mapping, va):
    linked = bytearray(raw)
    for off, kind, symbol in fields:
        assert kind == "R_X86_64_PLT32" and symbol.endswith("-0x0000000000000004")
        assert raw[off-1:off+4] == b"\xe8" + bytes(4)
        struct.pack_into("<i", linked, off, mapping[symbol]-va-off-4)
    return bytes(linked)


def compare():
    _, old, _ = bind(Object("base/probe.libkeys.*rcgu.o"))
    assert any("next_match" in symbol for _, _, symbol in old)
    raw, fields, mapping = bind(Object("inline/probe.libkeys.*rcgu.o"))
    for va in t.FILTERED_WALKERS:
        target = body(va)
        print("target", hex(va), hex(va+len(target)), target.hex())
        expected = calls(target, va)
        assert expected == [inner, outer, inner]
        linked = link(raw, fields, mapping, va)
        assert calls(linked, va) == expected
        wrong = {k: outer if v == inner else inner for k, v in mapping.items()}
        assert calls(link(raw, fields, wrong, va), va) != expected
        print("swapped destinations rejected")
        assert len(linked) == 1121 and len(target) == 1113 and linked != target
        print("linked", linked.hex())
        print("unequal positions including tail",
              sum(x != y for x, y in zip(linked, target)) + len(linked)-len(target))


if __name__ == "__main__":
    compare()
