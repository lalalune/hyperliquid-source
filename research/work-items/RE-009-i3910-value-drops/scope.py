"""RE-009 #3910. Fixed #115 subjects, disjoint reads and references."""
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
import json
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
sys.path.insert(0, str(WORK/"RE-009-i3910-archive-tx-placement"))
from check import SHA, addresses, one, require, sha, word
from check import prior

data = Path("artifacts/node/115/hl-node").read_bytes()
secs = {r["name"]: r for r in prior.sections(data)}


def read(addr, n):
    return prior.vread(data, secs, addr, n)


GROUP = {
    80: (0x2df9510, 0x30291f0, 0x3d0c6b0, 0x3f3beb0, 0x4232010, 0x4355e70,
         0x4534290, 0x4875680, 0x4df6040),
    388: (0x4530ce0, 0x57dcb00),
    411: (0x38f5730, 0x51c0000),
    427: (0x176ef00,),
    429: (0x176bde0, 0x2de7700, 0x3f2e610, 0x4231a30, 0x57db6f0),
    430: (0x39403e0, 0x5254400),
    446: (0x188f050, 0x1da3ea0, 0x26ac2d0, 0x277aef0, 0x29e67d0, 0x2aa5160,
          0x2c8ff60, 0x3016d70, 0x3cfbf50, 0x452f820, 0x4863860, 0x4def3d0,
          0x51b9ce0, 0x562b310, 0x5a44fa0),
    1056: (0x1768680, 0x176fa90, 0x27785d0, 0x3d59810, 0x4f30850, 0x5626f50, 0x594a500),
}
SUBJECTS = dict(sorted((a, n) for n, entries in GROUP.items() for a in entries))
TEXT, SIZE = (secs[".text"][k] for k in ("address", "size"))
require(sha(data) == SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        "wrong #115 ELF")
DYNAMIC, RESUME = addresses(data, secs)


def index(get, objects):
    """Skip a search row when the preceding function ends at a subject after alignment."""
    base = secs[".eh_frame_hdr"]["address"]
    header = get(base, 12)
    count = word(header, 8)
    require(header[:4] == bytes.fromhex("011b033b") and 12+8*count == secs[".eh_frame_hdr"]["size"],
            "search header")
    positions = {}
    outside = {}
    lengths = {}
    previous = 0
    for i in range(count):
        site = base+12+8*i
        if previous in SUBJECTS:
            positions[previous] = site
            previous = 0
            continue
        off, entry = struct.unpack("<ii", get(site, 8))
        a, p = base+off, base+entry
        require(a not in SUBJECTS and a not in outside, "unpredicted search entry")
        frame = get(p, 16)
        require(p+8+word(frame, 8) == a, "search and FDE disagree")
        previous = (a+word(frame, 12)+15) & ~15
        outside[a] = p
        lengths[p] = word(frame, 0)+4
    require(positions.keys() == SUBJECTS.keys() and len(positions) == 43, "skipped index rows")
    # Infer FDE offsets from the holes between successive disjoint records.
    inv = {p: a for a, p in outside.items()}
    ordered = sorted(inv)
    gaps = [(lo+lengths[lo], hi, inv[lo], inv[hi]) for lo, hi in zip(ordered, ordered[1:])
            if lo+lengths[lo] != hi]
    require(len(gaps) == 45, "frame gaps")
    rows = {}
    for a, n in SUBJECTS.items():
        size = len(objects[n]["fde"])//2
        p = one(start for start, end, left, right in gaps if left < a < right and end-start == size)
        rows[a] = (positions[a], struct.pack("<ii", a-base, p-base))
        outside[a] = p
    require(len(outside) == count and len(set(outside.values())) == count, "index bijection")
    return outside, rows, gaps


def objects():
    return {int(k): v for k, v in json.loads((HERE/"objects.json").read_bytes()).items()}


FDE, HEADERS, GAPS = index(read, objects())


def unique(items):
    return one(set(items))


def decode(body, a):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(body, a))
    require(sum(i.size for i in ins) == len(body), "incomplete disassembly")
    return ins


def hide(fill):
    """Construct text using only the intervals between the subjects."""
    buf = bytearray([fill])*SIZE
    cursor = TEXT
    for a, n in SUBJECTS.items():
        require(cursor <= a < a+n <= TEXT+SIZE, "text spans")
        buf[cursor-TEXT:a-TEXT] = read(cursor, a-cursor)
        cursor = a+n
    buf[cursor-TEXT:] = read(cursor, TEXT+SIZE-cursor)
    require(len(buf) == SIZE and all(buf[a-TEXT:a+n-TEXT] == bytes([fill])*n
                                    for a, n in SUBJECTS.items()), "subject contamination")
    return buf


def slot(v):
    return one(k for k, ref in DYNAMIC.items() if ref == v)


class Search:
    """No access to measured code. The table contains only outside FDE extents."""

    def __init__(self, text):
        self.text = text
        self.extents = {a: word(read(FDE[a]+12, 4), 0) for a in FDE if a not in SUBJECTS}
        self.starts = sorted(self.extents)
        self.lengths = defaultdict(list)
        self.edges = {}
        self.hits = {}
        for a in self.starts:
            self.lengths[self.extents[a]].append(a)

    def code(self, a):
        n = self.extents[a]
        require(TEXT <= a and a+n <= TEXT+SIZE, "disjoint function")
        return bytes(self.text[a-TEXT:a+n-TEXT])

    def owner(self, site):
        pos = bisect_right(self.starts, site)
        if pos:
            a = self.starts[pos-1]
            if site < a+self.extents[a]:
                return a
        return None

    def direct(self, a):
        if a not in self.edges:
            self.edges[a] = {i.address-a: i.operands[0].imm for i in decode(self.code(a), a)
                             if i.mnemonic in ("call", "jmp") and i.operands[0].type == X86_OP_IMM}
        return self.edges[a]

    def edge(self, a, offset):
        return self.direct(a)[offset]

    def pattern(self, name, raw, fields):
        fields = tuple(fields)
        require(fields and all(raw[i:i+4] == bytes(4) for i in fields), "nonzero object field")
        out = []
        for a in self.lengths[len(raw)]:
            b = bytearray(self.code(a))
            for off in fields:
                b[off:off+4] = bytes(4)
            if b == raw:
                out.append(a)
        require(out, "no matching disjoint control for "+name)
        self.hits[name] = out

    def survey(self, watch):
        """Retain even possible false positives in a raw reference census."""
        used = {a: [] for a in sorted(watch)}
        for op in (b"\xe8", b"\xe9", b"\x8d"):
            pos = -1
            lea = op == b"\x8d"
            while True:
                pos = self.text.find(op, pos+1)
                if pos < 0 or pos+(6 if lea else 5) > SIZE:
                    break
                if lea and self.text[pos+1] & 0xc7 != 5:
                    continue
                off = pos+(2 if lea else 1)
                dest = TEXT+off+4+word(self.text, off)
                if dest in used:
                    used[dest].append(TEXT+pos)
        for a, (kind, dest) in DYNAMIC.items():
            if kind == "relative" and dest in used:
                used[dest].append(a)
        require(used[0x231bc30] == [0x26984c4] and 0x2b3de72 in used[0x6449510]
                and used[0x2b2be60] == [0x6449510], "outside call, LEA and addend controls")
        self.used = used
