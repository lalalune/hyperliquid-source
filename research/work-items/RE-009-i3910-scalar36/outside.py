"""Static, disjoint view. Remove all three scalar visitors before indexing any measured record."""
from collections import defaultdict
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

WORK = Path("research/work-items")
sys.path.insert(0, str(WORK/"RE-009-i3910-props-link"))
from image import DIGEST, TARGET, Outside, at_target, check, one, sha, word, instructions
sys.path.pop(0)

STARTS = (0x1419900, 0x14199b0, 0x1419d40)


def uleb(buf, i):
    number = 0
    for shift in range(0, 35, 7):
        b = buf[i]
        i += 1
        number += (b & 127) << shift
        if b < 128:
            return number, i
    raise ValueError("overlong LSDA ULEB")


def lsda_length(header):
    check(header[:2] in (b"\xff\xff", b"\xff\x9b"), "unsupported LSDA")
    typed = header[1] == 0x9b
    length, p = uleb(header, 2 if typed else 3)
    return (p+length+(4 if typed else 3)) & ~3


def call_sites(data, code):
    n = sum(i.size for i in code)
    check(len(data) == lsda_length(data) and data[:2] == b"\xff\x9b", "compiler LSDA")
    limit, i = uleb(data, 2)
    check(i+limit == len(data)-4 and data[i] == 1, "LSDA type table")
    length, i = uleb(data, i+1)
    stop = i+length
    rows, end = [], 0
    starts = {ins.address for ins in code}
    while i < stop:
        start, i = uleb(data, i)
        size, i = uleb(data, i)
        pad, i = uleb(data, i)
        action, i = uleb(data, i)
        check(end <= start and start+size <= n and start in starts and pad in starts and action in (0, 1),
              "call-site geometry")
        end = start+size
        rows.append([start, size, pad, action])
    check(i == stop and data[stop:stop+2] == b"\x7f\0" and not any(data[stop+2:]) and any(row[2] for row in rows), "LSDA padding")
    return rows


class View(Outside):
    def __init__(self, fill, objects):
        self.base, self.parts, self.dyn = {}, {}, {}
        self.imports, self.plt, self.hidden, self.omit = {}, {}, [], []
        with TARGET.open("rb") as f:
            elf = ELFFile(f)
            for name in (".text", ".eh_frame_hdr", ".eh_frame", ".gcc_except_table", ".rodata",
                         ".data.rel.ro", ".got", ".plt"):
                s = elf.get_section_by_name(name)
                self.base[name], self.parts[name] = s["sh_addr"], bytearray(s.data())
            for name in (".rela.dyn", ".rela.plt"):
                rel = elf.get_section_by_name(name)
                tab = elf.get_section(rel["sh_link"])
                for slot, info, addend in struct.iter_unpack("<QQq", rel.data()):
                    if info == 8:
                        self.dyn[slot] = addend
                    if (info & 0xffffffff) in (6, 7):
                        check(addend == 0, "import addend")
                        self.imports[slot] = tab.get_symbol(info >> 32).name
        self.got = range(self.base[".got"], self.base[".got"]+len(self.parts[".got"]), 8)

        def hide(name, a, n):
            i = a-self.base[name]
            check(0 <= i and i+n <= len(self.parts[name]), "redaction outside section")
            self.parts[name][i:i+n] = bytes([fill])*n
            self.hidden.append((a, a+n))
            self.omit.append((name, hex(a), n))

        step = one({(len(objects[k]["body"])//2+15)&~15 for k in ("double", "word", "byte")})
        for pc in STARTS:
            hide(".text", pc, step)
        base, hdr = self.base[".eh_frame_hdr"], self.parts[".eh_frame_hdr"]
        check(hdr[:4] == bytes.fromhex("011b033b") and base+4+word(hdr, 4) == self.base[".eh_frame"]
              and len(hdr) == 12+8*word(hdr, 8), "frame index")
        # An exterior FDE followed by a subject after alignment identifies a missing row.
        self.sizes, self.by_size, frames, rows = {}, defaultdict(list), {}, {}
        expected = None
        for i in range(12, len(hdr), 8):
            if expected in STARTS:
                rows[expected] = base+i
                hide(".eh_frame_hdr", base+i, 8)
                expected += step
                continue
            pc, frame = base+word(hdr, i), base+word(hdr, i+4)
            check(pc not in STARTS, "missed subject")
            head = self.at(frame, 16, ".eh_frame")
            n = word(head, 12)
            check(frame+8+word(head, 8) == pc and all(pc+n <= p or p+step <= pc for p in STARTS),
                  "overlapping extent")
            self.sizes[pc] = n
            self.by_size[n].append(pc)
            frames[frame] = (pc, word(head, 0)+4)
            expected = (pc+n+15)&~15
        check(tuple(rows) == STARTS and len(frames)+len(rows) == word(hdr, 8), "outside index")
        self.starts = {pc: frame for frame, (pc, _) in frames.items()}
        self.ordered = sorted(self.sizes)
        frame_order = sorted(frames)
        gaps = [(f, f+frames[f][1], g) for f, g in zip(frame_order, frame_order[1:]) if f+frames[f][1] < g]
        self.layout = {}
        for group in (STARTS[:2], STARTS[2:]):
            check(group[-1]+step in self.sizes, "next visible FDE")
            lo, pos, hi = one((a, p, b) for a, p, b in gaps
                              if frames[a][0] < group[0] and group[-1] < frames[b][0] and
                              (frames[a][0]+self.sizes[frames[a][0]]+15)&~15 == group[0] and
                              frames[b][0] == group[-1]+step)
            span = (hi-pos)//len(group)
            check(span*len(group) == hi-pos and span == 40 and
                  all(abs(len(objects[k]["fde"])//2-span) <= 4 for k in ("double", "word", "byte")),
                  "compiler CFI length")
            hide(".eh_frame", pos, hi-pos)
            tables, cies = [], []
            for neighbor in (lo, hi):
                buf = self.at(neighbor, 21, ".eh_frame")
                check(buf[16] == 4, "neighbor has no LSDA")
                tables.append(neighbor+17+word(buf, 17))
                cies.append(neighbor+4-word(buf, 4))
            start = tables[0]+lsda_length(self.at(tables[0], 8, ".gcc_except_table"))
            table_size = one({len(objects[k]["lsda"])//2 for k in ("double", "word", "byte")})
            check(start+table_size*len(group) == tables[1], "compiler LSDA versus exterior gap")
            hide(".gcc_except_table", start, tables[1]-start)
            for i, pc in enumerate(group):
                self.layout[pc] = dict(frame_size=span, row=rows[pc], frame=pos+i*span, lsda=start+i*table_size,
                                       cie=one(set(cies)), neighbors=[lo, hi], outside_tables=tables)
        for off in range(16, len(self.parts[".plt"]), 16):
            stub = self.base[".plt"]+off
            ins = self.at(stub, 6, ".plt")
            if ins[:2] == b"\xff\x25":
                slot = at_target(ins, stub, 2)
                if self.imports.get(slot) == "_Unwind_Resume":
                    self.plt[stub] = slot
