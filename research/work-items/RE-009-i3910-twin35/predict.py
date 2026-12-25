"""Independent Rust rel32 predictions for #115. No prior windows or exact-copy records."""
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-009-i3910-props-link")
from image import TARGET, DIGEST, Outside, at_target, check, one, sha, word

# Test intervals known from the question and its old source. No field values supplied.
HOLD = (0x14c5370, 0x14c5380, 0x14c5590)
BRACKETS = ((0xba0e9c, 0x14c52d0, 0x14c5390, 2), (0xba0ec4, 0x14c5540, 0x14c55a0, 1))
# Incoming route anchors, plus call instruction offsets. Route membership is static.
ROUTES = {"parse": (0x1563bc0, 0x30, 0x38a, 0x1c),
          "time": (0x1549950, 0x1b5, 0xdd, 0x22),
          "msg": (0x150d640, 0x212, 0x24),
          "post": (0x44681e0, 0x199, 0x1e5, 0x14)}
ROLES = ("object_drop", "object_ref", "object_boxed", "object_downcast", "object_drop_front", "backtrace")


class Projection(Outside):
    """Read only the needed sections. Withhold index cells before parsing the index."""
    def __init__(self, fill):
        self.parts, self.base, self.hidden, self.ranges = {}, {}, [], []
        with TARGET.open("rb") as f:
            elf = ELFFile(f)
            for name in (".text", ".rodata", ".data.rel.ro", ".eh_frame", ".eh_frame_hdr", ".got"):
                sec = elf.get_section_by_name(name)
                self.base[name], self.parts[name] = sec["sh_addr"], bytearray(sec.data())
            self.dyn = {a: p for a, info, p in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
                        if info == 8}
        self.got = range(self.base[".got"], self.base[".got"]+len(self.parts[".got"]), 8)

        def blind(sec, pc, n):
            off = pc-self.base[sec]
            check(off >= 0 and off+n <= len(self.parts[sec]), sec)
            self.parts[sec][off:off+n] = bytes([fill])*n
            self.hidden.append((pc, pc+n))
            self.ranges.append((sec, pc, n))

        for pc in HOLD:
            blind(".text", pc, 16)
        holes = set()
        for row, _, _, count in BRACKETS:
            blind(".eh_frame_hdr", row+8, count*8)
            holes.update(row+8*i for i in range(1, count+1))
        base, hdr = self.base[".eh_frame_hdr"], self.parts[".eh_frame_hdr"]
        check(hdr[:4] == bytes.fromhex("011b033b") and base+4+word(hdr, 4) == self.base[".eh_frame"], "header")
        self.index = {base+pc: (base+fr, base+12+8*i)
                      for i, (pc, fr) in enumerate(struct.iter_unpack("<ii", hdr[12:]))
                      if base+12+8*i not in holes}
        check(len(self.index)+len(holes) == word(hdr, 8) and not self.index.keys() & set(HOLD), "partial index")
        # Only the exterior starts, plus the preceding record length, locate the missing FDEs.
        prev, nxt = (self.index[p][0] for p in (0x14c4f20, 0x14c5640))
        self.first = prev+4+word(self.at(prev, 4, ".eh_frame"))
        self.span = nxt-self.first
        blind(".eh_frame", self.first, self.span)
        cies = {f+4-word(self.at(f+4, 4, ".eh_frame")) for f in (prev, nxt)}
        self.cie = one(cies)
        self.sizes, self.by_size = {}, defaultdict(list)
        for pc, (fr, _) in self.index.items():
            d, n = struct.unpack("<iI", self.at(fr+8, 8, ".eh_frame"))
            check(fr+8+d == pc and all(pc+n <= a or pc >= a+16 for a in HOLD), "exterior function range")
            self.sizes[pc] = n
            self.by_size[n].append(pc)
        self.bracketed = {}
        for row, prev, nxt, count in BRACKETS:
            check(self.index[prev][1] == row and self.index[nxt][1] == row+8*(count+1), "brackets")
            first = (prev+self.sizes[prev]+15) & ~15
            check(first+16*count == nxt, "bracket size")
            for i in range(count):
                self.bracketed[first+16*i] = row+8*(i+1)
        check(tuple(self.bracketed) == HOLD, "independent outside bounds")
        self.ordered = sorted(self.index)


def link(raw, pc, off, dest):
    check(raw[off:off+4] == bytes(4), "nonzero relocation")
    return raw[:off]+struct.pack("<i", dest-(pc+off+4))+raw[off+4:]


def route(v, root, *offsets):
    pc, trace = root, []
    for off in offsets:
        i = one(i for i in v.code(pc) if i.address == pc+off)
        check(i.mnemonic == "call" and (i.bytes[0] == 0xe8 or i.bytes[:2] == b"\xff\x15"), "call")
        d = at_target(i.bytes, i.address, i.size-4)
        slot = d if i.size == 6 else None
        if slot:
            check(slot in v.got, "bad GOT cell")
            d = v.dyn[slot]
        check(d in v.sizes, "non-exterior destination")
        trace.append(dict(caller=hex(pc), insn=hex(i.address), via=hex(slot) if slot else None, to=hex(d)))
        pc = d
    return pc, trace


def candidates(v, fn):
    return v.matches(bytes.fromhex(fn["raw"]), [r["offset"] for r in fn["fields"]])


def table(v, obj, addr):
    raw = bytes.fromhex(obj["raw"])
    check(v.at(addr, len(raw), ".data.rel.ro") == raw, "allocation layout")
    check([i for i in range(0, len(raw), 8) if addr+i in v.dyn] ==
          [r["offset"] for r in obj["fields"]], "RELATIVE slot set")


def arg(v, pc, off):
    return at_target(v.at(pc+off, 4), pc+off, 0)


def role(v, obj, tag, mode):
    fs, ts = obj["functions"], obj["tables"]
    ctor, calls = route(v, *ROUTES[tag])
    options = candidates(v, fs["ctor"])
    check(ctor in options, "wrong constructor")
    vt = arg(v, ctor, 8)
    table(v, ts["error"], vt)
    funcs = {k: v.dyn[vt+8*i] for i, k in enumerate(ROLES)}
    for k, pc in funcs.items():
        check(pc in candidates(v, fs[k]), "callback mismatch "+k)
    inner = arg(v, funcs["object_ref"], 7)
    boxed = arg(v, funcs["object_boxed"], 6)
    display = v.dyn[boxed+40]
    for k, slot in (("inner", inner), ("boxed", boxed), ("display", display)):
        table(v, ts[k], slot)
    check(v.dyn[boxed+32] == v.dyn[display+24], "Display disagrees")
    actual_id = v.at(arg(v, funcs["object_downcast"], 8), 16, ".rodata").hex()
    check((actual_id == obj["typeid"]) == (tag != "post"), "unexpected TypeId")
    if tag == "post":
        # Independent negative. A crate-local TypeId cannot anchor the original QuoteError.
        msg = b"cannot shell-quote string containing nul byte"
        fmt = v.dyn[inner+32]
        check(arg(v, fmt, 14) == one(v.literal(msg)) and v.at(fmt+18, 5) == b"\xba\x2d\0\0\0", "shlex Display")
    else:
        pcs = candidates(v, fs["object_downcast"])
        check(funcs["object_downcast"] in [p for p in pcs if
              v.at(arg(v, p, 8), 16, ".rodata").hex() == obj["typeid"]], "downcast")
    # Two separately usable projections. The omitted cell and omitted call fields are never read.
    start = v.dyn[boxed if mode == "ctor" else display]
    check(start in v.bracketed, "wrong drop address")
    lazy = candidates(v, fs["lazy"])
    fields = fs["drop"]["fields"]
    f = one(fields)
    check((f["kind"], f["position"], f["offset"], f["addend"]) == (4, 0, 11, -4)
          and f["symbol"] == fs["lazy"]["symbol"], "drop field")
    paths = {"ctor": ctor} if mode == "ctor" else {k: funcs[k] for k in ("object_drop", "object_drop_front")}
    edges = []
    for k, pc in paths.items():
        edge = one(e for e in fs[k]["fields"] if e["symbol"] == f["symbol"])
        off = edge["offset"]
        check(edge["kind"] == 4 and v.at(pc+off-1, 1) == b"\xe8", "external direct call")
        dest = arg(v, pc, off)
        check(dest in lazy, "not a LazyLock candidate")
        edges.append(dict(function=hex(pc), role=k, field=off, destination=hex(dest)))
    dest = one({int(e["destination"], 16) for e in edges})
    raw = bytes.fromhex(fs["drop"]["raw"])
    check(len(raw) == 16 and raw[10] == 0xe9, "compiler tail transfer")
    return dict(start=start, placed=link(raw, start, 11, dest).hex(), destination=hex(dest),
                typeid=actual_id, calls=calls, constructors=list(map(hex, options)), error_table=hex(vt),
                methods={k: hex(n) for k, n in funcs.items()}, inner=hex(inner), boxed=hex(boxed),
                display=hex(display), layout=struct.unpack("<QQ", v.at(boxed+8, 16, ".data.rel.ro")),
                candidates=list(map(hex, lazy)), edges=edges)


def predict(v, objects):
    roles = {}
    for tag in ROUTES:
        a, b = (role(v, objects[tag], tag, k) for k in ("ctor", "drop"))
        edges = a.pop("edges")+b.pop("edges")
        check(a == b, "independent projection disagreement")
        roles[tag] = dict(a, edges=edges)
    check(roles["time"]["start"] == roles["msg"]["start"] and
          roles["time"]["placed"] == roles["msg"]["placed"], "shared glue")
    check({r["start"] for r in roles.values()} == set(v.bracketed), "missing bound")
    # Frame emission order is the increasing PC order inside this CIE group.
    ff, records = v.first, []
    for pc in sorted(v.bracketed):
        key = one(k for k, r in roles.items() if k != "msg" and r["start"] == pc)
        obj = objects[key]
        cie = bytes.fromhex(obj["cie"])
        check(v.at(v.cie, len(cie), ".eh_frame") == cie, "CIE bytes")
        fr = bytearray.fromhex(obj["fde"])
        check(word(fr) == len(fr)-4 and word(fr, 8) == 0 and word(fr, 12) == 16, "compiler FDE")
        struct.pack_into("<Ii", fr, 4, ff+4-v.cie, pc-(ff+8))
        hdr = v.base[".eh_frame_hdr"]
        records.append(dict(pc=pc, tag=key, hdr=v.bracketed[pc], index=struct.pack("<ii", pc-hdr, ff-hdr).hex(),
                            address=ff, fde=fr.hex()))
        ff += len(fr)
    check(ff == v.first+v.span, "unwind extent")
    return dict(target=DIGEST, hidden=v.ranges, cie=hex(v.cie), roles=roles, frames=records)


def run(objects):
    check(sha(TARGET.read_bytes()) == DIGEST, "Linux #115 digest")
    last = None
    for fill in (0x55, 0xcc):
        view = Projection(fill)
        result = predict(view, objects)
        check(last is None or last == result, "redaction-dependent")
        last = result
        del view
    return result


if __name__ == "__main__":
    root = Path(sys.argv[1])
    prediction = run(json.loads((root/"objects.json").read_text()))
    (root/"prediction.json").write_text(json.dumps(prediction, indent=2)+"\n")
