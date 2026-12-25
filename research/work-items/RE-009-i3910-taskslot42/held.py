"""Censor text, unwind, table entries and RELATIVE addends before placement."""
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
OTHER = ITEMS/"RE-009-i3910-tokio39"
sys.path.insert(0, str(OTHER))

from project import u, check, sha, only
from fde_extents import parse_cie

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLE = 0x64494c0
SLOTS = {TABLE+32, TABLE+48}
PC = dict(join=0x2b183b0, shutdown=0x2b2eef0, set_stage=0x2b316b0, complete=0x2b34b40)
SIZE = dict(join=462, shutdown=318, set_stage=351, complete=663)
# Holes bounded by surviving records. Placement must reproduce these independently.
HOLES = dict(join=(0xbe62cc, 0x117ea20, 0x117ea60, 0x262324, 0x262350),
             shutdown=(0xbe6724, 0x11810d0, 0x118111c, 0x264518, 0x264538),
             set_stage=(0xbe6804, 0x118198c, 0x11819dc, 0x264964, 0x26498c),
             complete=(0xbe68ac, 0x1181fb4, 0x1181ff8, 0x264fc8, 0x265000))


class Hidden(u.Image):
    def __init__(self, fill):
        data = bytearray(Path(u.TARGET).read_bytes())
        check(sha(data) == SHA == u.SHA256, "sole Linux x86-64 node #115")
        self.secs = {s["name"]: s for s in u.sections(data)}
        cuts = {}

        def erase(name, a, n):
            p = self._offset(name, a)
            check(n > 0 and self._offset(name, a+n-1) == p+n-1 and p not in cuts, "cut length")
            cuts[p] = n
            data[p:p+n] = bytes([fill])*n

        for k, a in PC.items():
            h, lo, hi, left, right = HOLES[k]
            erase(".text", a, SIZE[k])
            erase(".eh_frame_hdr", h, 8)
            erase(".eh_frame", lo, hi-lo)
            erase(".gcc_except_table", left, right-left)
        found = set()
        s = self.secs[".rela.dyn"]
        for j in range(0, s["size"], 24):
            slot, ty = unpack_from("<QQ", data, s["offset"]+j)
            if slot in SLOTS:
                check(slot not in found and ty == 8, "RELATIVE slot")
                found.add(slot)
                erase(".rela.dyn", s["address"]+j+16, 8)
                erase(".data.rel.ro", slot, 8)
        check(found == SLOTS and len(cuts) == 20, "physical redaction")
        self.data = bytes(data)
        check(all(self.data[i:i+n] == bytes([fill])*n for i, n in cuts.items()), "cuts filled")
        self.slots, self._frames, self.cies, self.fdes, self.indices = {}, {}, {}, {}, {}
        for slot, ty, add in iter_unpack("<QQq", self.section(".rela.dyn")):
            if slot not in SLOTS and ty == 8:
                check(slot not in self.slots, "one relocation per slot")
                self.slots[slot] = u.TARGET_NAMES.get(add, hex(add))
        self.header = self.secs[".eh_frame_hdr"]["address"]
        hdr = self.section(".eh_frame_hdr")
        check(hdr[:4].hex() == "011b033b" and len(hdr) == 12+8*unpack_from("<I", hdr, 8)[0], "index")
        missing = {q[0] for q in HOLES.values()}
        for j in range(12, len(hdr), 8):
            if self.header+j in missing:
                continue
            x, y = unpack_from("<ii", hdr, j)
            pc, fde = self.header+x, self.header+y
            check(pc not in PC.values() and pc not in self.fdes, "disjoint entry")
            q = self._offset(".eh_frame", fde)
            size, delta, offset, n, aug = unpack_from("<IIiIB", self.data, q)
            check(offset+fde+8 == pc and n > 0 and aug in (0, 4) and size >= 13+aug, "FDE")
            cie = fde+4-delta
            lsda = None
            if aug:
                value = unpack_from("<i", self.data, q+17)[0]
                if value:
                    lsda = fde+17+value
            self.indices[pc] = self.header+j
            self.fdes[pc] = dict(start=pc, end=pc+n, fde=fde, cie=cie, lsda=lsda)
            if cie not in self.cies:
                common = self._record_bytes(cie)
                check(common[4:8] == bytes(4), "CIE header")
                self.cies[cie] = parse_cie(common, 0, 8, len(common), cie, 0)
        check(list(self.fdes) == sorted(self.fdes), "ordered remaining PCs")
        for key, a in PC.items():
            check(not any(t < a+SIZE[key] and b["end"] > a for t, b in self.fdes.items()), "no aliases")

    def section(self, name):
        s = self.secs[name]
        return self.data[s["offset"]:s["offset"]+s["size"]]


def rows(elf, pc, frame, previous, following):
    a = elf.indices[previous] + 8
    check(a == elf.indices[following]-8, "one missing index row")
    return dict(address=hex(a), raw=pack("<ii", pc-elf.header, frame-elf.header).hex())
