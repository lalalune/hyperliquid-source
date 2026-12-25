"""Only registered starts and lengths are granted from the assignment."""
from bisect import bisect_left
from pathlib import Path
from types import SimpleNamespace
import json
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
sys.path.insert(0, str(ITEMS/"RE-009-i3910-index-reference"))
from replay import SHA, digest, refs, require
from blind import Blind, only

CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ENTRIES = {
    0x14c5a80: 14, 0x14c5ad0: 14, 0x294a910: 20, 0x4234520: 13, 0x42345f0: 14,
    0x4234650: 14, 0x430b290: 25, 0x4775340: 14, 0x4e184c0: 25, 0x4e62520: 14,
    0x4ecdef0: 11, 0x4ecdf00: 11, 0x57b9360: 25, 0x5c3ed30: 9,
}


def load(name):
    return json.loads((HERE/name).read_bytes())


def encode(obj):
    return (json.dumps(obj, sort_keys=True, indent=2)+"\n").encode()


def same(a, b, why="comparison"):
    require(a == b, why)


def shape(m):
    return dict(size=m["size"], fields=[m["field"]["offset"]], sha256=m["sha256"])


def body(m):
    b = bytes.fromhex(m["body"])
    off = m["field"]["offset"]
    same(digest(b), m["sha256"])
    same(len(b), m["size"])
    require(m["field"]["kind"] in (2, 9) and m["field"]["addend"] == -4 and 0 < off <= len(b)-4,
            "relocation metadata")
    same(b[off:off+4], bytes(4), "unplaced displacement")
    same(off, only(pc+length-4 for pc, length, _, arg in CS.disasm_lite(b, 0) if "rip" in arg), "instruction")
    same(m["field"]["kind"], 9 if b[off-2:off] == b"\xff\x25" else 2)
    return b


def prediction_target():
    # Keep the full ref-checker symbol search and its initial text index out of prediction.
    elf = refs.uc.load_target()
    dynamic, got = {}, {}
    section = elf.secs[".rela.dyn"]
    start = section["offset"]
    slots = elf.secs[".got"]
    for at, info, addend in struct.iter_unpack("<QQq", elf.data[start:start+section["size"]]):
        if info & 0xffffffff == refs.uc.R_RELATIVE:
            dynamic[at] = addend
            if slots["address"] <= at < slots["address"]+slots["size"]:
                got.setdefault(addend, []).append(at)
    node = SimpleNamespace(pointer=dynamic, slots=got, plt={}, imports={})
    return SimpleNamespace(elf=elf, node=node, native={})


class View(Blind):
    def __init__(self, target, fill):
        allowed = {a: f for a, f in target.elf.fdes.items() if a not in ENTRIES}
        reduced = dict(allowed)
        reduced.update({a: {"end": a+n} for a, n in ENTRIES.items()})
        image = SimpleNamespace(data=target.elf.data, secs=target.elf.secs, fdes=reduced)
        super().__init__(SimpleNamespace(elf=image, node=target.node, native=target.native),
                         [dict(start=a, size=n) for a, n in ENTRIES.items()])
        self.frames = {}
        self.fill = fill
        for a, n in ENTRIES.items():
            self.hide(a, n, ".text")
        # Infer the shared CIE from the disjoint twenty-byte FDEs of these code sizes.
        self.cie = only(f["cie"] for a, f in allowed.items() if f["end"]-a in ENTRIES.values()
                        and self.word32(f["fde"], ".eh_frame") == 16)
        self.hide(self.cie, 24, ".eh_frame")
        order = sorted(reduced)
        plain = sorted(a for a, f in allowed.items() if f["cie"] == self.cie)
        self.header = self.secs[".eh_frame_hdr"]["address"]
        for a in ENTRIES:
            i = bisect_left(plain, a)
            left, right = (allowed[plain[j]] for j in (i-1, i))
            at = left["fde"]
            length = self.word32(at, ".eh_frame")+4
            gap = [x for x in ENTRIES if left["start"] < x < right["start"]]
            same(at+length+20*len(gap), right["fde"], "unwind gap")
            fde = at+length+20*gap.index(a)
            slot = self.header+12+8*bisect_left(order, a)
            self.hide(fde, 20, ".eh_frame")
            self.hide(slot, 8, ".eh_frame_hdr")
            self.frames[a] = (slot, fde, left["start"], right["start"])

    def hide(self, p, n, section):
        j = self.pos(p, section)
        self.data[j:j+n] = bytes([self.fill])*n

    def word32(self, a, section):
        return struct.unpack_from("<I", self.data, self.pos(a, section))[0]

    def word(self, p):
        return struct.unpack("<Q", self.read(p, 8))[0]

    def decode(self, a):
        return list(CS.disasm_lite(self.read(a, self.extents[a]), a))

    def occurrences(self, raw):
        s = self.secs[".rodata"]
        pos = s["offset"]
        found = []
        while True:
            pos = self.data.find(raw, pos, s["offset"]+s["size"])
            if pos == -1:
                return found
            found.append(pos-s["offset"]+s["address"])
            pos += 1

    def identity(self, m):
        raw = bytes.fromhex(m["literal"])
        same(len(raw), 16)
        return only(self.occurrences(raw))

    def frame(self, a, m):
        slot, pos, left, right = self.frames[a]
        b = bytearray.fromhex(m["fde"])
        same((len(b), bytes(b[8:])), (20, struct.pack("<III", 0, m["size"], 0)), "frame")
        same(bytes.fromhex(m["cfa"]), bytes(4))
        same(len(bytes.fromhex(m["cie"])), 24)
        struct.pack_into("<Ii", b, 4, pos+4-self.cie, a-pos-8)
        header = struct.pack("<ii", a-self.header, pos-self.header)
        return dict(cie=hex(self.cie), cie_bytes=m["cie"], fde=hex(pos), fde_bytes=b.hex(),
                    header=hex(slot), header_bytes=header.hex(), neighbors=[hex(left), hex(right)])
