"""Hold out the five functions and their FDEs until predictions are fixed."""
from collections import defaultdict
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
WI = Path("research/work-items").resolve()
sys.path.insert(0, str(WI / "RE-009-i3910-commit-placement"))
import witness
from witness import Target, compare, only, require, sha, SHA

LIST, FAST, LATE, EARLY, VECTOR = 0x2e4bdc0, 0x4591af0, 0x582ae20, 0x1553950, 0x22fc5b0
SIZE = {LIST: 227, FAST: 160, LATE: 316, EARLY: 316, VECTOR: 100}

from elf_index import sections

NAMES = {LIST: "list", FAST: "short", LATE: "lazy", EARLY: "lazy", VECTOR: "vector"}


def word(b, i=0):
    return struct.unpack_from("<i", b, i)[0]


def previous_size(b):
    # All four disjoint predecessors have a one-byte ULEB for the length.
    require(b[0] == 255 and b[1] in (255, 155), "neighbor table")
    if b[1] == 255:
        require(b[2] == 1 and b[3] < 128, "untyped call sites")
        return (4+b[3]+3) & ~3
    require(b[2] < 128 and b[3] == 1, "typed call sites")
    return (3+b[2]+4) & ~3


def neighbors(t, f):
    b = t.read(f, 21)
    require(b[16] == 4, "adjacent FDE augmentation")
    return f+4-word(b, 4), f+17+word(b, 17)


def outside_table(t, a, extent):
    # One typed table on each side. Reject a table that could belong to the list.
    n = previous_size(t.read(a, 4))
    b = t.read(a, n)
    require(b[:2] == b"\xff\x9b" and b[3] == 1 and b[4] < 128, "outside encoding")
    stop = 5+b[4]
    require(b[stop:stop+2] == b"\x7f\x00" and not any(b[stop+2:]), "outside actions")
    i, fields = 5, []
    while i < stop:
        value = shift = 0
        while True:
            part = b[i]
            i += 1
            value |= (part & 127) << shift
            if part < 128:
                break
            shift += 7
        fields.append(value)
    require(i == stop and len(fields)%4 == 0 and max(fields[2::4]) >= extent, "outside landing")
    return [a, n, max(fields[2::4]), sha(b)]


class Five(witness.Blind):
    def __init__(self, model, fill=0xcc):
        self.sealed = False
        self.preflight = []
        self.data = Path("artifacts/node/115/hl-node").read_bytes()
        require(sha(self.data) == SHA ==
                "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "target pin")
        self.sections = [s for s in sections(self.data) if s["flags"] & 2]
        sec = {s["name"]: s for s in self.sections}
        self.decoder = Cs(CS_ARCH_X86, CS_MODE_64)
        self.decoder.detail = True
        self.proof = {}
        self.lengths = defaultdict(list)
        self.fdes = {}
        self.index = set()
        hdr = sec[".eh_frame_hdr"]["address"]
        b = self.read(hdr, 12)
        count = word(b, 8)
        require(b[:4].hex() == "011b033b" and 12+8*count == sec[".eh_frame_hdr"]["size"], "index")
        holes = {}
        following = None
        for i in range(count):
            site = hdr+12+8*i
            if following in SIZE:
                holes[following] = site
                following = None
                continue
            rel, off = struct.unpack("<ii", self.read(site, 8))
            a, p = rel+hdr, off+hdr
            require(a not in SIZE and a not in self.fdes, "unpredicted index record")
            # No lookups through the five omitted .eh_frame_hdr records.
            b = self.read(p, 16)
            extent = word(b, 12)
            require(p+8+word(b, 8) == a and extent > 0, "outside FDE")
            self.fdes[a] = dict(start=a, end=a+extent, fde=p)
            self.index.add((a, p))
            self.lengths[extent].append(a)
            following = (a+extent+15) & ~15
        require(set(holes) == set(SIZE), "skipped index")
        indexed = sorted((p, a) for a, p in self.index)
        gaps = []
        for (lo, left), (hi, right) in zip(indexed, indexed[1:]):
            p = lo+4+word(self.read(lo, 4))
            if p < hi:
                gaps.append((lo, p, hi, left, right))
        self.plans = {}
        for a, n in SIZE.items():
            obj = model[NAMES[a]]
            frame = bytearray.fromhex(obj["fde"])
            table = bytes.fromhex(obj["lsda"])
            lo, p, hi, left, right = only(
                g for g in gaps if g[3] < a < g[4] and g[2]-g[1] == len(frame))
            require(word(frame)+4 == len(frame) and frame[8:12] == bytes(4) and
                    word(frame, 12) == n, "compiler CFI")
            if table:
                cie, lower = neighbors(self, lo)
                other, upper = neighbors(self, hi)
                addr = lower+previous_size(self.read(lower, 4))
                require(other == cie and addr % 4 == 0 and frame[16:21] == bytes.fromhex("0400000000"),
                        "LSDA augmentation")
                if a == LIST:
                    # Hypothesis from exploration. This gap also has one outside LSDA on each side.
                    before = outside_table(self, addr, n)
                    addr += before[1]
                    after = outside_table(self, addr+len(table), n)
                    require(after[0]+after[1] == upper, "intervening tables")
                    self.proof["list_lsda_neighbors"] = [before, after]
                else:
                    require(addr+len(table) == upper, "LSDA gap")
                struct.pack_into("<i", frame, 17, addr-p-17)
            else:
                require(a == FAST and frame[16] == 0 and self.read(lo+16, 1) == self.read(hi+16, 1)
                        == bytes(1), "no LSDA")
                cie = lo+4-word(self.read(lo+4, 4))
                require(hi+4-word(self.read(hi+4, 4)) == cie, "no-personality CIE")
                addr = lower = upper = None
            struct.pack_into("<ii", frame, 4, p+4-cie, a-p-8)
            self.plans[a] = dict(cie=cie, neighbors=[lo, hi, left, right, lower, upper],
                                 fde=[p, frame.hex()], lsda=[addr, table.hex()],
                                 index=[holes[a], struct.pack("<ii", a-hdr, p-hdr).hex()])
        self.saved = {}
        self.spans = {}
        masked = bytearray(self.data)
        for a, n in SIZE.items():
            self.spans[a] = n
            for k in ("index", "fde", "lsda"):
                start, value = self.plans[a][k]
                if value:
                    self.spans[start] = len(value)//2
        require(len(self.spans) == 19, "overlapping subjects")
        for start, n in self.spans.items():
            s = self.section(start)
            off = s["offset"]+start-s["address"]
            self.saved[off] = masked[off:off+n]
            masked[off:off+n] = bytes([fill])*n
        # Check that the boundary procedure never inspected a hidden range through read().
        spans = sorted(self.spans.items())
        for a, n in self.preflight:
            require(all(a+n <= p or a >= p+sz for p, sz in spans), "overlap in boundary derivation")
        self.proof["boundary_reads"] = len(self.preflight)
        self.preflight = None
        self.data = bytes(masked)
        self.sealed = True
        for start, n in self.spans.items():
            for va in (start, start+n-1):
                try:
                    self.read(va, 1)
                except ValueError as exc:
                    require(str(exc) == "withheld", "wrong exclusion")
                else:
                    raise ValueError("unguarded read")
        rela = sec[".rela.dyn"]
        self.relative = {a: off for a, k, off in
                         struct.iter_unpack("<QQq", self.read(rela["address"], rela["size"])) if k == 8}

    def read(self, addr, size):
        if self.preflight is not None:
            self.preflight.append((addr, size))
        if self.sealed:
            require(all(addr >= a+n or addr+size <= a for a, n in self.spans.items()), "withheld")
        return Target.read(self, addr, size)

    def unseal(self):
        raw = bytearray(self.data)
        for off, b in self.saved.items():
            raw[off:off+len(b)] = b
        require(self.sealed and sha(raw) == SHA, "unseal")
        self.sealed = False
        Target.__init__(self)
