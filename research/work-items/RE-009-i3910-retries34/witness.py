"""#115 blinded projection. Only the index, next FDE and disjoint functions provide binding inputs."""
from bisect import bisect_right
from collections import defaultdict
import hashlib
import importlib.util
from pathlib import Path
import re
import struct
import sys

import capstone

WI = Path("research/work-items")
sys.path.insert(0, str(WI / "RE-009-i3910-storage-reference-check"))
import refs  # noqa: E402

uc, placer, check = refs.uc, refs.placer, refs.require
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = Path("artifacts/node/115/hl-node")
COPY, REMOVE, GATE = 0x15612a0, 0x1561530, 0x1563fc0
EXTENTS = {COPY: 654, REMOVE: 1080, GATE: 342}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


frame = module("frame", WI / "RE-009-node115-i3910-pair-b/verify.py")
verify = module("check_refs", refs.HERE / "verify.py")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def one(it, why):
    rows = set(it)
    check(len(rows) == 1, f"{why}: {rows}")
    return rows.pop()


def occurrences(data, pat):
    at = data.find(pat)
    while at >= 0:
        yield at
        at = data.find(pat, at+1)


def objset(folder):
    files = sorted(folder.glob("*.o"))
    check(files and all("no-opt" not in f.name for f in files), "missing or ambiguous build")
    blobs = [p.read_bytes() for p in files]
    return placer.Build(blobs), {p.name: sha(b) for p, b in zip(files, blobs, strict=True)}


class Body:
    """One unmodified post-ThinLTO STT_FUNC, with the object that defines each referenced symbol."""

    def __init__(self, build, sym, local=None):
        self.build, self.sym = build, sym
        self.obj, self.sec, pos, size, kind = local or build.find(sym)
        self.raw, self.masks = self.obj.body(self.sec, pos, size)
        self.rels = self.obj.relocations(self.sec)
        check((pos, size, kind) == (0, len(self.obj.section(self.sec)), placer.FUNC), "whole function")
        labels, = [lbl for lbl, s, p, n in self.obj.functions() if (s, p, n) == (self.sec, pos, size)]
        sec = self.obj.section_name(self.sec)
        check(sym in labels and sec.startswith(".text.") and any(sec.endswith("."+x) for x in labels),
              "section and its aliases")
        check(all(t in (2, 4, 9) and a in (-4, 20) and self.raw[o:o+4] == bytes(4)
                  for o, (t, _, a) in self.rels.items()), "unexpected relocation")

    def name(self, off):
        idx = self.rels[off][1]
        name, _, sec, _, _ = self.obj.syms[idx]
        return self.obj.text(name) or self.obj.section_name(sec).removeprefix(".text.")

    def child(self, off):
        _, _, sec, _, _ = self.obj.syms[self.rels[off][1]]
        local = (self.obj, sec, 0, len(self.obj.section(sec)), placer.FUNC) if sec else None
        return Body(self.build, self.name(off), local)

    def metadata(self):
        obj = frame.Elf(self.obj.data, 1)
        obj.function(self.sym, len(self.raw))
        rs, eh = list(obj.rels(".eh_frame")), obj.get(".eh_frame")
        table, code = ".gcc_except_table."+self.sym, ".text."+self.sym
        f, = [o-8 for o, _, name, _ in rs if name == code]
        c = f+4-struct.unpack_from("<I", eh, f+4)[0]
        cf, ff = frame.record(eh, c), frame.record(eh, f)
        check([r for r in rs if c <= r[0] < c+len(cf) or f <= r[0] < f+len(ff)] ==
              [(c+19, 2, frame.DW, 0), (f+8, 2, code, 0), (f+17, 2, table, 0)], "CFI relocation set")
        check(list(obj.rels(".data."+frame.DW)) == [(0, 1, "rust_eh_personality", 0)] and
              ".rela"+table not in obj.names, "personality and LSDA")
        return cf, ff, obj.get(table)


class Blind(uc.Image):
    """Do not feed the measured FDEs to an unwind parser. Rebuild the outside index from .eh_frame_hdr."""

    def __init__(self, data, fill, lengths):
        self.secs = {s["name"]: s for s in uc.sections(data)}
        sec = self.secs[".eh_frame_hdr"]
        base = sec["address"]
        # Exterior index rows are anchors. Withhold every interior row *before* parsing the table.
        brackets = [(0xba405c, (COPY, REMOVE), 0x1560ff0, 0x1561970),
                    (0xba40bc, (GATE,), 0x1563d10, 0x1564120)]
        self.hidden = [(".eh_frame_hdr", row+8, 8*len(group)) for row, group, *_ in brackets]
        h = bytearray(data[sec["offset"]:sec["offset"]+sec["size"]])
        gaps = set()
        for _, start, size in self.hidden:
            h[start-base:start-base+size] = bytes([fill])*size
            gaps.update(range(start, start+size, 8))
        check(h[:4] == b"\x01\x1b\x03\x3b" and len(h) == 12+8*struct.unpack_from("<I", h, 8)[0], "index")
        index = {base+k: (base+f, base+12+8*i)
                 for i, (k, f) in enumerate(struct.iter_unpack("<ii", h[12:])) if base+12+8*i not in gaps}
        check((len(index)+len(gaps))*8+12 == len(h) and not index.keys() & EXTENTS.keys(), "exterior index")
        self.index, self.layout = {}, {}
        for anchor, group, prev, nxt in brackets:
            ff, row = index[prev]
            check(row == anchor and index[nxt][1] == anchor+8+len(group)*8, "adjacent outside rows")
            fp = self._offset(".eh_frame", ff)
            ff += 4+struct.unpack_from("<I", data, fp)[0]
            for i, pc in enumerate(group):
                next_pc = group[i+1] if i+1 < len(group) else nxt
                check(next_pc == (pc+EXTENTS[pc]+15)&~15, "text alignment")
                self.index[pc] = ff, row+8*(i+1)
                self.hidden.extend([(".text", pc, next_pc-pc), (".eh_frame", ff, lengths[pc])])
                ff += lengths[pc]
            check(ff == index[nxt][0], "compiler FDE extent vs exterior index")
            first = group[0]
            outside = (prev, nxt)
            tables, cies = [], []
            for other in outside:
                ff = index[other][0]
                pos = self._offset(".eh_frame", ff)
                check(data[pos+16] == 4, "neighbor lacks LSDA")
                tables.append(ff+17+struct.unpack_from("<i", data, pos+17)[0])
                cies.append(ff+4-struct.unpack_from("<I", data, pos+4)[0])
            before, after = tables
            p = self._offset(".gcc_except_table", before)
            lsda = uc.parse_lsda(data, p, p+after-before, lambda *_: None)
            lo = (before+len(lsda["raw"])+3)&~3
            self.hidden.append((".gcc_except_table", lo, after-lo))
            self.layout[first] = (lo, after, one(cies, "shared CIE"))
        buf = bytearray(data)
        for name, va, n in self.hidden:
            off = self._offset(name, va)
            buf[off:off+n] = bytes([fill])*n
        self.data = bytes(buf)
        del buf, data
        self.fdes, self.sizes, self.used = {}, defaultdict(list), {}
        for pc, (ff, _) in index.items():
            pos = self._offset(".eh_frame", ff)
            d, size = struct.unpack_from("<iI", self.data, pos+8)
            check(ff+8+d == pc and all(pc+size <= a or pc >= a+n for a, n in EXTENTS.items()), "outside FDE bounds")
            self.fdes[pc] = dict(start=pc, end=pc+size, fde=ff)
            self.sizes[size].append(pc)
        self.starts = sorted(self.fdes)
        self.node = placer.Node(self, [(a, a+n) for sec, a, n in self.hidden if sec == '.text'])
        self.ins = {}

    def read(self, name, va, n):
        check(all(name != sect or va+n <= a or va >= a+m for sect, a, m in self.hidden), "held-out read")
        off = self._offset(name, va)
        check(va+n <= self.secs[name]["address"]+self.secs[name]["size"], "section overrun")
        return self.data[off:off+n]

    def body(self, start, size):
        return self.read(".text", start, size)

    def matches(self, b):
        return [pc for pc in self.sizes[len(b.raw)] if uc.same_code(b.raw, b.masks, self.body(pc, len(b.raw)))]

    def decode(self, va, n):
        check(self.fdes[va]["end"] == va+n, f"wrong FDE extent {va:#x}")
        if va not in self.ins:
            data = self.body(va, n)
            ins = {i.address-va: i for i in MD.disasm(data, va)}
            check(sum(i.size for i in ins.values()) == n, f"incomplete disassembly {va:#x}")
            self.ins[va] = ins
            self.used[hex(va)] = dict(size=n, sha256=sha(data), edges={})
        return self.ins[va]

    def edge(self, va, n, off, jump=False):
        i = self.decode(va, n)[off]
        check(i.mnemonic == ("jmp" if jump else "call") and i.bytes[0] == (0xe9 if jump else 0xe8)
              and i.size == 5, "direct transfer")
        dest = i.operands[0].imm
        self.used[hex(va)]["edges"][hex(off)] = [i.bytes.hex(), hex(dest)]
        return dest

    def incoming(self, wanted):
        """Census of direct E8/E9 users in .text. Validate each site by decoding its enclosing outside FDE."""
        sec = self.secs[".text"]
        off = sec["offset"]
        code = self.data[off:off+sec["size"]]
        out = {va: [] for va in wanted}
        for match in re.finditer(rb"[\xe8\xe9]", code):
            pos = match.start()
            if pos+5 > len(code):
                continue
            site = sec["address"]+pos
            dest = site+5+struct.unpack_from("<i", code, pos+1)[0]
            if dest not in out or self.node.is_measured(site):
                continue
            root = self.starts[bisect_right(self.starts, site)-1]
            n = self.fdes[root]["end"]-root
            check(self.edge(root, n, site-root, code[pos] == 0xe9) == dest, "incoming transfer")
            out[dest].append(site)
        return out
