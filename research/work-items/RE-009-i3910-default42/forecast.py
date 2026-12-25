"""Place four bytecode initialization sections from Rust and exterior references."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import json
import struct
import sys

import capstone as cs

sys.path.insert(0, "tools")
import unwind_compare_115 as u  # noqa: E402
from unwind_compare_115 import require  # noqa: E402

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items")
PROBE = BASE / "RE-009-i3910-default34/compiler.bin"
JEM = BASE / "RE-002-node115-jemalloc-source-link/linked-comparison.json"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OBJECT = "538da447ab3ba64ed64ec75196aab5750a63b8e7cdd50592d6c7cd72f30e7d80"
# These ranges select the experiment. No addresses below serve as symbol values.
OMIT = {0x4350040: 547, 0x4350673: 73, 0x43543A0: 18, 0x4357B90: 175}
LEGACY, DELEGATION = 0x4325CD0, 0x4325E80
CLONES = (0x3DA0CD0, 0x41F8060)
LOGS = (0x4330700, 0x432FDF0, 0x432F9A0, 0x43309E0, 0x43301C0)
CLEANUP = 0x4354CC0
RIP = cs.x86.X86_REG_RIP


def sha(data):
    return sha256(data).hexdigest()


def dump(doc):
    return (json.dumps(doc, indent=2) + "\n").encode()


def one(seq, message):
    values = list(seq)
    require(len(values) == 1, f"{message}: {len(values)} candidates")
    return values[0]


def aligned(n, step):
    return (n + step - 1) // step * step


def holdout(fill):
    image = u.load_target()
    require(u.SHA256 == TARGET and fill in (0, 0xCC), "node or fill")
    data = bytearray(image.data)
    for start, n in OMIT.items():
        require(image.fdes[start]["end"] == start + n, "holdout FDE")
        at = image._offset(".text", start)
        data[at:at+n] = bytes([fill]) * n
    image.data = bytes(data)
    return image


class Witness:
    """Expose exterior functions, data, dynamic relocations and FDE bounds."""

    def __init__(self, image):
        self.e = image
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.md.detail = True
        self.reads = {}
        self.sites = []
        self.rel = {}
        for slot, info, value in struct.iter_unpack("<QQq", self.section(".rela.dyn")):
            if info == 8:
                require(slot not in self.rel, "duplicate loader slot")
                self.rel[slot] = value

    def section(self, section):
        require(section in (".rodata", ".rela.dyn", ".rela.plt"), "section")
        meta = self.e.secs[section]
        return self.e.data[meta["offset"]:meta["offset"] + meta["size"]]

    def at(self, section, start, n):
        require(section in (".data.rel.ro", ".rodata", ".plt"), "data section")
        pos = self.e._offset(section, start)
        require(self.e._offset(section, start+n-1) == pos+n-1, "read length")
        return self.e.data[pos:pos+n]

    def length(self, va):
        return self.e.fdes[va]["end"] - va if va in self.e.fdes else None

    def body(self, va):
        size = self.length(va)
        require(size and all(va+size <= p or p+n <= va for p, n in OMIT.items()),
                "forbidden code input")
        b = self.e.body(va, size)
        self.reads[hex(va)] = [size, sha(b)]
        return b

    def observe(self, root):
        calls, leas = [], []
        body = self.body(root)
        end = root
        for i in self.md.disasm(body, root):
            end = i.address + i.size
            if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
                calls.append((i.address, i.operands[0].imm))
            elif i.mnemonic == "lea" and i.operands[1].type == cs.CS_OP_MEM and i.operands[1].mem.base == RIP:
                leas.append((i.address, end + i.disp))
        require(end == root + len(body), "exterior decode")
        return calls, leas

    def agree(self, roots, method, count, predicate):
        found = []
        for root in roots:
            rows = self.observe(root)[0 if method == "call" else 1]
            values = Counter(t for pc, t in rows if predicate(t))
            value = one((v for v, n in values.items() if n == count), "exterior " + method)
            self.sites.append([hex(root), method, hex(value), [hex(pc) for pc, t in rows if t == value]])
            found.append(value)
        return one(set(found), "exterior agreement")

    def got(self, fn):
        meta = self.e.secs[".got"]
        return one((slot for slot, target in self.rel.items() if fn == target and
                    meta["address"] <= slot < meta["address"] + meta["size"]), "GOT")

    def resume(self):
        symbols = list(self.e._symtab(".dynsym", ".dynstr"))
        slot = one((p for p, info, a in struct.iter_unpack("<QQq", self.section(".rela.plt"))
                    if info & 0xffffffff == 7 and not a and symbols[info >> 32][0] == "_Unwind_Resume"),
                   "resume slot")
        meta = self.e.secs[".plt"]
        hits = []
        for va in range(meta["address"], meta["address"]+meta["size"], 16):
            i = next(self.md.disasm(self.at(".plt", va, 16), va, 1))
            if (i.mnemonic == "jmp" and i.operands[0].type == cs.CS_OP_MEM
                    and i.operands[0].mem.base == RIP and va+i.size+i.disp == slot):
                hits.append(va)
        return one(hits, "resume PLT"), slot


def source():
    raw = PROBE.read_bytes()
    require(sha(raw) == OBJECT, "compiler input")
    return u.Object(raw)


def location(w, o, section, va):
    raw = o.section(section)
    require(len(raw) == 24 and w.at(".data.rel.ro", va, 24) == raw, "Location")
    require(list(o.relocations(section)) == [0], "Location fields")
    kind, symbol, add = o.relocations(section)[0]
    _, _, idx, offset, _ = o.syms[symbol]
    require(kind == 1 and idx == 27 and va in w.rel, "Location file operand")
    size = int.from_bytes(raw[8:16], "little")
    require(w.at(".rodata", w.rel[va], size) == o.section(idx)[offset+add:offset+add+size],
            "Location path")
    return [hex(va), hex(w.rel[va]), size, *struct.unpack("<II", raw[16:])]


def compatible(w, o, idx, va):
    rel = o.relocations(idx)
    require(u.same_code(o.section(idx), [(x, 4) for x in sorted(rel)], w.body(va)),
            "unrelated exterior function")
    require(not u.differences(o.frame(idx, 0), w.e.frame(va)), "unrelated exterior frame")


def rip_field(w, o, idx, va, off):
    require(o.relocations(idx)[off][0] in (2, 9) and o.relocations(idx)[off][2] == -4,
            "exterior displacement")
    return va + off + 4 + struct.unpack_from("<i", w.body(va), off)[0]


def unique_blob(w, raw):
    data = w.section(".rodata")
    pos = data.find(raw)
    require(pos >= 0 and data.find(raw, pos+1) < 0, "ambiguous merged constant")
    return w.e.secs[".rodata"]["address"] + pos


def dyn_symbols(w, outer, o):
    # Previously compiled panic/Once functions. The verifier also authenticates
    # their available source rows before any new comparison is proposed.
    funcs = {
        "13unwrap_failed": 0x1680C10,
        "18handle_alloc_error": 0x141E251,
        "9panic_fmt": 0x1680E80,
        "16panic_in_cleanup": 0x1680CAB,
        "4Once4call": 0x5C87D50,
    }
    jem = json.loads(JEM.read_bytes())
    require(jem["target_sha256"] == TARGET, "jemalloc target")
    for api in ("malloc", "sdallocx"):
        row = one((r for r in jem["records"] if r["builds"][0]["symbol"] == "_rjem_" + api),
                  "allocator symbol")
        require(sha(w.body(row["start"])) == row["sha256"], "allocator body")
        funcs["_rjem_je_" + api] = row["start"]
    slots = {name: w.got(val) for name, val in funcs.items()}
    require(slots["4Once4call"] == rip_field(w, o, 8, outer, 0x3C), "exterior Once slot")
    resume, jump = w.resume()
    slots["_Unwind_Resume"] = resume
    return slots, {name: [hex(val), hex(slots[name])] for name, val in funcs.items()} | {
        "_Unwind_Resume": [hex(jump), hex(resume)]}


def select(w, o):
    # All addresses in the symbol table come from material outside the four extents.
    outer = w.agree([LEGACY], "call", 1, lambda t: w.length(t) == len(o.section(8)))
    compatible(w, o, 8, outer)
    table = rip_field(w, o, 8, outer, 0x2C)
    require(w.at(".data.rel.ro", table, 40) == o.section(31), "outer vtable")
    require([o.syms[i][2] for k, i, a in o.relocations(31).values()] == [14, 5],
            "outer compiler slots")
    code = {5: w.rel[table+32], 14: w.rel[table+24],
            10: w.agree(CLONES, "call", 5, lambda t: w.length(t) == len(o.section(10))),
            16: w.agree((LEGACY, DELEGATION), "call", 1, lambda t: w.length(t) == len(o.section(16)))}
    require({va: len(o.section(idx)) for idx, va in code.items()} == OMIT, "exterior identities")

    # Adjacent monomorphizations in the two-CGU object. The following tests
    # check the alignment hypothesis against both closure bodies and their table.
    prev = one((t for t, row in w.e.fdes.items() if row["end"] - t == len(o.section(3))
                and aligned(row["end"], o.sh[5][8]) == code[5]), "preceding setter")
    compatible(w, o, 3, prev)
    slot = one((k for k, v in w.rel.items() if v == prev), "setter address-taken use")
    inner = slot - 32
    require(inner+24 in w.rel, "missing inner shim")
    copy = w.rel[inner+24]
    compatible(w, o, 12, copy)
    require(w.at(".data.rel.ro", inner, 40) == o.section(35) and
            [o.syms[i][2] for k, i, a in o.relocations(35).values()] == [12, 3], "inner vtable")
    setter_loc = rip_field(w, o, 3, prev, 0x33)
    require(setter_loc == rip_field(w, o, 12, copy, 0x33) and
            w.got(0x1680C10) == rip_field(w, o, 3, prev, 0x39) ==
            rip_field(w, o, 12, copy, 0x39), "two setters")

    low = w.e.secs[".rodata"]["address"]
    high = low + w.e.secs[".rodata"]["size"]
    zero = w.agree([DELEGATION], "lea", 1,
                   lambda t: low <= t < high and w.at(".rodata", t, 1) == o.section(27)[:1])
    diagnostic = w.agree([CLEANUP], "lea", 6,
                         lambda t: low <= t < high - 60 and w.at(".rodata", t, 60) == o.section(41))
    panic_loc = w.agree([CLEANUP], "lea", 6,
                        lambda t: t in w.rel and low <= w.rel[t] < high and
                        w.at(".data.rel.ro", t, 24) == o.section(42))
    # A five-slot immutable Bytes table with the same two conversion methods.
    def static(t):
        return (w.rel.get(t+8) == 0x161BE20 and w.rel.get(t+16) == 0x161BD80 and
                all(t+x in w.rel for x in (0, 24, 32)))

    byte_table = w.agree(LOGS, "lea", 1, static)
    require(w.at(".data.rel.ro", byte_table, 40) == o.section(28), "Bytes table")
    for offset, idx in ((0, 20), (24, 22), (32, 19)):
        compatible(w, o, idx, w.rel[byte_table+offset])
    require(rip_field(w, o, 20, w.rel[byte_table], 0x16) == byte_table, "self clone")
    once_loc = rip_field(w, o, 8, outer, 0x33)
    data = {27: zero, 28: byte_table, 30: unique_blob(w, o.section(30)), 33: once_loc,
            35: inner, 37: setter_loc, 41: diagnostic, 42: panic_loc}
    locs = [location(w, o, i, data[i]) for i in (33, 37, 42)]
    imports, symbols = dyn_symbols(w, outer, o)
    notes = dict(outer=hex(outer), setters=[hex(prev), hex(copy)], locations=locs,
                 tables=[[hex(t), [hex(w.rel[t+k]) for k in slots]] for t, slots in
                         ((table, [24, 32]), (inner, [24, 32]), (byte_table, range(0, 40, 8)))],
                 imports=symbols)
    return code, data, imports, notes


def place(o, code, data, imports):
    records = []
    for idx, va in sorted(code.items()):
        section = o.section(idx)
        symbol = one((names[0] for names, z, off, n in o.functions()
                      if z == idx and off == 0 and n == len(section)), "complete compiler function")
        raw = bytearray(section)
        fields = []
        end = 0
        for off, (kind, sym, add) in sorted(o.relocations(idx).items()):
            require(end <= off <= len(raw)-4 and not any(raw[off:off+4]), "compiler PC field")
            end = off+4
            name, ty, z, value, size = o.syms[sym]
            if z:
                require(kind == (4 if z in code else 2), "local relocation")
                addr = (code | data)[z] + value
                label = f"section {z} + {value}"
                require(z != 27 or value + add + 4 == 0, "only the NUL string is merged")
            else:
                label = o.text(name)
                key = one((k for k in imports if label.endswith(k)), "import " + label)
                require(kind == (4 if key == "_Unwind_Resume" else 9), "PLT or GOT")
                addr = imports[key]
            displacement = addr + add - (va + off)
            raw[off:end] = struct.pack("<i", displacement)
            fields.append(dict(offset=off, kind=kind, addend=add, symbol=label,
                               base=hex(addr), destination=hex(addr+add+4),
                               encoded=raw[off:end].hex()))
        records.append(dict(section=idx, start=va, end=va+len(raw), symbol=symbol,
                            unlinked_sha256=sha(section), fields=fields,
                            prediction=raw.hex(), sha256=sha(raw)))
    return records


def forecast(fill):
    w = Witness(holdout(fill))
    o = source()
    code, data, imports, notes = select(w, o)
    rows = place(o, code, data, imports)
    require(sum(len(row["fields"]) for row in rows) == 30, "compiler operands")
    return dict(target_sha256=TARGET, compiler_sha256=OBJECT, external=w.reads,
                uses=w.sites, evidence=notes, data=[(k, hex(v)) for k, v in data.items()],
                records=rows)


if __name__ == "__main__":
    first = dump(forecast(0))
    require(first == dump(forecast(0xCC)), "redaction sensitivity")
    if sys.argv[1:] == ["--save"]:
        (HERE / "forecast.json").write_bytes(first)
    else:
        require(len(sys.argv) == 1 and first == (HERE / "forecast.json").read_bytes(), "plan drift")
    print(f"PASS 00/cc four withheld extents 813 bytes 30 fields {sha(first)}")
