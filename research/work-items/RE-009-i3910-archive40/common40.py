"""Unlinked compiler forms and a static image denying reads from every measured interval."""
from collections import defaultdict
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

ENTRIES = {0x3d3f240: 239, 0x3d40850: 729, 0x4652d10: 458, 0x465c560: 374, 0x5af60d0: 533}
ARCHIVE = 0x5af60d0
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def load(name):
    return json.loads((HERE/name).read_bytes())


def encode(x):
    return (json.dumps(x, sort_keys=True, indent=2)+"\n").encode()


def same(a, b, reason="comparison"):
    require(a == b, reason)


def shape(row):
    return dict(size=row["size"], sha256=row["sha256"], fields=[f["offset"] for f in row["fields"]])


def operand(raw, offset, k):
    if k == 4:
        require(raw[offset-1] in (0xe8, 0xe9), "direct")
    elif k == 2:
        require(raw[offset-3] in (0x48, 0x4c) and raw[offset-2] == 0x8d and raw[offset-1] & 0xc7 == 5, "LEA")
    elif k == 9:
        require(raw[offset-2:offset] in (b"\xff\x15", b"\xff\x25")
                or raw[offset-2] == 0x8b and raw[offset-1] & 0xc7 == 5, "GOT")
    else:
        raise ValueError("unexpected relocation")


def check_form(row):
    raw = bytes.fromhex(row["body"])
    same(len(raw), row["size"])
    same(digest(raw), row["sha256"])
    last = 0
    for f in row["fields"]:
        off, k = f["offset"], f["kind"]
        require(last <= off <= len(raw)-4 and not f["delta"] and f.get("addend", -4) == -4, "field extent")
        same(raw[off:off+4], bytes(4), "object relocation")
        operand(raw, off, k)
        last = off+4


def inputs():
    rows = load("compiler.json")
    peers = load("peers.json")
    for row in rows:
        check_form(row)
    for row in peers.values():
        # Some peers have wider code-generation vocabularies. External role reads below are decoded.
        b = bytes.fromhex(row["body"])
        same(digest(b), row["sha256"])
        require(all(b[f["offset"]:f["offset"]+4] == bytes(4) for f in row["fields"]), "peer bytes")
    forms = defaultdict(list)
    for r in rows:
        forms[r["size"]].append(r)
    fmt = only(f["symbol"] for r in rows if r["size"] in (374, 458, 729)
               for f in r["fields"] if "format_escaped_str" in f["symbol"])
    x, y = forms[239]
    # Two separate 239 B functions use distinct local monomorphizations of the formatter.
    # Choose the one bound to the same symbol as both map-entry writers and the 729 B function.
    for key in ("body", "frame"):
        same(x[key], y[key], "two 239 B forms")
    same([f["compiled"] for f in x["fields"]], [f["compiled"] for f in y["fields"]])
    forms[239] = [r for r in forms[239] if fmt in {f["symbol"] for f in r["fields"]}]
    by_start = {}
    for a, n in ENTRIES.items():
        r, = forms[n]
        by_start[a] = r
    return by_start, peers


class View(Blind):
    def __init__(self, target, forms, fill):
        outside = {a: r for a, r in target.elf.fdes.items() if a not in ENTRIES}
        self.outside = outside
        # Keep only the proposed starts and compiler sizes at the held addresses.
        fdes = {**outside, **{a: {"end": a+r["size"]} for a, r in forms.items()}}
        elf = SimpleNamespace(data=target.elf.data, secs=target.elf.secs, fdes=fdes)
        reduced = SimpleNamespace(elf=elf, node=target.node, native=target.native)
        super().__init__(reduced, [dict(start=a, size=r["size"]) for a, r in forms.items()])
        for a, n in ENTRIES.items():
            p = self.pos(a, ".text")
            self.data[p:p+n] = bytes([fill])*n
        self.instructions = {}

    def decode(self, a):
        if a not in self.instructions:
            b = self.read(a, self.extents[a])
            self.instructions[a] = list(CS.disasm_lite(b, a))
        return self.instructions[a]

    def direct(self, a):
        return [(pc-a+1, int(arg, 16)) for pc, n, op, arg in self.decode(a)
                if op in ("call", "jmp") and n == 5 and arg.startswith("0x") and int(arg, 16) in self.extents
                and int(arg, 16) != a]

    def field(self, a, f):
        n, k, off = self.extents[a], f["kind"], f["offset"]
        require(not f["delta"] and off in {pc-a+z-4 for pc, z, _, _ in self.decode(a) if z >= 5},
                "peer instruction boundary")
        raw = self.read(a, n)
        operand(raw, off, k)
        return a+off+4+struct.unpack_from("<i", raw, off)[0]

    def peer(self, r):
        return only(self.code(shape(r)))

    def in_section(self, p, n, section):
        s = self.secs[section]
        return s["address"] <= p and p+n <= s["address"]+s["size"]
