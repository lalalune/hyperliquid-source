"""Static, disjoint view. Remove all five projection, vector and marker helpers before indexing any measured record."""
from collections import defaultdict
from pathlib import Path
import struct
import re
import bisect
import sys

from elftools.elf.elffile import ELFFile

WORK = Path("research/work-items")
sys.path.insert(0, str(WORK/"RE-009-i3910-props-link"))
from image import DIGEST, TARGET, Outside, at_target, check, one, sha, word, instructions
sys.path.pop(0)

SUBJECTS = {0x153f470: "dirs", 0x1540a40: "files", 0x2304910: "drop", 0x5963570: "grow", 0x5c3e4f0: "marker"}
STARTS = tuple(SUBJECTS)


def uleb(buf, i):
    number = 0
    for shift in range(0, 35, 7):
        b = buf[i]
        i += 1
        number += (b & 127) << shift
        if b < 128:
            return number, i
    raise ValueError("overlong LSDA ULEB")


def logical_lsda_length(header):
    check(header[:2] in (b"\xff\xff", b"\xff\x9b"), "unsupported LSDA")
    typed = header[1] == 0x9b
    length, p = uleb(header, 2 if typed else 3)
    # In this compiler family the only typed action is -1, followed by
    # an empty exception-specification list (one terminating ULEB).
    return p+length+int(typed)


def lsda_length(header):
    return (logical_lsda_length(header)+3) & ~3


def call_sites(data, code):
    n = sum(i.size for i in code)
    if not data:
        return []
    check(len(data) == lsda_length(data), "compiler LSDA")
    typed = data[1] == 0x9b
    i = 2
    if typed:
        limit, i = uleb(data, 2)
        check(i+limit == len(data)-4, "LSDA type table")
    check(data[i] == 1, "LSDA call-site encoding")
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
    if typed:
        check({s[3] for s in rows} == {0,1} and data[logical_lsda_length(data)-1] == 0,
              "exception specification")
    trailer = b"\x7f\0" if typed else b""
    check(i == stop and data[stop:stop+len(trailer)] == trailer and not any(data[stop+len(trailer):])
          and any(row[2] for row in rows), "LSDA padding")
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

        strides = {}
        for pc, key in SUBJECTS.items():
            n = len(objects[key]["body"])//2
            strides[pc] = (n+15)&~15
            hide(".text", pc, strides[pc])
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
                expected = None
                continue
            pc, frame = base+word(hdr, i), base+word(hdr, i+4)
            check(pc not in STARTS, "missed subject")
            head = self.at(frame, 16, ".eh_frame")
            n = word(head, 12)
            check(frame+8+word(head, 8) == pc and all(pc+n <= p or p+strides[p] <= pc for p in STARTS),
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
        for pc, key in SUBJECTS.items():
            obj = objects[key]
            check(pc+strides[pc] in self.sizes, "next visible start")
            lo,pos,hi = one((a,p,b) for a,p,b in gaps if frames[a][0] < pc < frames[b][0]
                            and abs(b-p-len(obj["fde"])//2) <= 4)
            hide(".eh_frame", pos, hi-pos)
            cies, tables, options = [], [], []
            for neighbor in (lo, hi):
                buf = self.at(neighbor, 21, ".eh_frame")
                cies.append(neighbor+4-word(buf, 4))
                check(buf[16] == (4 if obj["lsda"] else 0), "neighbor CIE augmentation")
                if obj["lsda"]:
                    tables.append(neighbor+17+word(buf, 17))
            if tables:
                start = tables[0]+lsda_length(self.at(tables[0], 8, ".gcc_except_table"))
                size = len(obj["lsda"])//2
                check(start+size <= tables[1] and (tables[1]-start-size)%4 == 0, "LSDA gap")
                hide(".gcc_except_table", start, tables[1]-start)
                options = list(range(start, tables[1]-size+1, 4))
                check(len(options)==1,"LSDA interval not unique")
            self.layout[pc] = dict(frame_size=hi-pos, row=rows[pc], frame=pos, cie=one(set(cies)),
                                   neighbors=[lo,hi], outside_tables=tables, lsda_options=options)
        # A disjoint formatter takes the marker formatter's address and
        # indexes its own relative jump table. Leave the latter visible.
        marker = one(pc for pc,k in SUBJECTS.items() if k=="marker")
        self.marker_owner, self.marker_site = one(self.incoming({marker})[marker])
        ins = self.code(self.marker_owner)
        check(any(i.address==self.marker_site and i.mnemonic=="lea" for i in ins),"formatter callback")
        index = next(i for i in ins if i.mnemonic=="lea" and "rip" in i.op_str)
        self.adjacent = at_target(bytes(index.bytes),index.address,index.size-4)
        count = len(objects["marker"]["arms"])*4
        self.switch = self.adjacent-count
        check(self.switch%4==0,"relative jump table alignment")
        hide(".rodata",self.switch,count)
        earlier = b"internal error: entered unreachable code: invalid Once state"
        check(self.at(self.switch-len(earlier),len(earlier),".rodata")==earlier,"lower exterior bound")
        for off in range(16, len(self.parts[".plt"]), 16):
            stub = self.base[".plt"]+off
            ins = self.at(stub, 6, ".plt")
            if ins[:2] == b"\xff\x25":
                slot = at_target(ins, stub, 2)
                if self.imports.get(slot) == "_Unwind_Resume":
                    self.plt[stub] = slot

    def rip_users(self, targets):
        """Locate plausible LEAs, vector loads and indirect calls, then check decoded boundaries."""
        base, data = self.base[".text"], self.parts[".text"]
        query = set(targets)
        out = {k: [] for k in query}
        cache = {}
        for m in re.finditer(rb"[\x8b\x8d\x6f\x74\xef\xdb\xeb\xff\x28\x10][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", data):
            off = m.end()
            if off+4 > len(data):
                continue
            dest = at_target(data, base, off)
            if dest not in query:
                continue
            site = base+off
            j = bisect.bisect_right(self.ordered, site)-1
            pc = self.ordered[j]
            if j<0 or site+4>pc+self.sizes[pc]:
                continue
            if pc not in cache:
                cache[pc] = {i.address+i.size-4:(i.address,i.mnemonic)
                             for i in self.code(pc) if "rip" in i.op_str}
            if site in cache[pc]:
                out[dest].append([pc, *cache[pc][site]])
        return out
