"""RE-004 #3908: node #115 spot order user checks 0x5af1960, 0x5af1ba0 and 0x22e7f80.

verify.py                  static: committed bodies.bin and census.json against the pinned ELF
verify.py --build OUT      OUT/a, OUT/b and OUT/changed hold replay.sh objects; checks both
                           builds, CFI and the negative control (--write refreshes the records)
The node is read as data and never executed.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT / "artifacts/node/115/hl-node"
SIZE = 566
PREFIX = "node115-re004-spot-user-check-"
# start, probe symbol, offset in bodies.bin, direct callees, Location operand
WINDOWS = [
    (0x5af1960, "check_a", 0, {"search": 0x57f8ff0, "get": 0x4dc0590}, 0x64bc590),
    (0x5af1ba0, "check_b", SIZE, {"search": 0x57f8ff0, "get": 0x4dc0590}, 0x64bc590),
    (0x22e7f80, "check_a", 0, {"search": 0x24cd450, "get": 0x2db0710}, 0x642d210),
]
GOT = {"spot_halted": (0x64e4ec0, 0x3c11a70), "token_open": (0x64e4ec8, 0x3c07600),
       "token_refused": (0x64e4ed0, 0x3c09af0), "convert": (0x64e4ed8, 0x3c4b1a0),
       "panic_bounds_check": (0x64df620, 0x1680cbf)}
LOCATION = ["l1/src/spot_meta.rs", 590, 25]
CALLERS = {0x5af1960: [0x517b12a, 0x57ca616], 0x5af1ba0: [0x517c21a, 0x57cab06],
           0x22e7f80: [0x22e5d56, 0x289517a]}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Image:
    def __init__(self):
        self.blob = NODE.read_bytes()
        check(sha(self.blob) == DIGEST, "target digest")
        elf = ELFFile(io.BytesIO(self.blob))
        self.loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.relative, self.globdat = {}, {}
        dynsym = elf.get_section_by_name(".dynsym")
        for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
            if r["r_info_type"] == 8:
                self.relative[r["r_offset"]] = r["r_addend"]
            elif r["r_info_type"] == 6:
                self.globdat[r["r_offset"]] = dynsym.get_symbol(r["r_info_sym"]).name
        self.cies, fdes = eh_frame_records(self.blob)
        self.fdes = {f["start"]: f for f in fdes}
        self.text = elf.get_section_by_name(".text")

    def at(self, va, n):
        for s in self.loads:
            if s["p_vaddr"] <= va and va + n <= s["p_vaddr"] + s["p_filesz"]:
                o = va - s["p_vaddr"] + s["p_offset"]
                return self.blob[o:o + n]
        raise ValueError("unmapped " + hex(va))

    def word(self, va):
        return self.relative.get(va, struct.unpack("<Q", self.at(va, 8))[0])

    def location(self, va):
        ptr, length = self.word(va), self.word(va + 8)
        line, col = struct.unpack("<II", self.at(va + 16, 8))
        return [self.at(ptr, length).decode(), line, col]

    def fde(self, va):
        f = self.fdes.get(va)
        check(f is not None, "no FDE starts at " + hex(va))
        return f

    def direct_callers(self, va):
        """Every E8 rel32 in .text whose destination is va."""
        off, base, n = self.text["sh_offset"], self.text["sh_addr"], self.text["sh_size"]
        a = np.frombuffer(self.blob, dtype=np.uint8, count=n, offset=off)
        idx = np.nonzero(a[:-4] == 0xE8)[0]
        word = (a[idx + 1].astype(np.int64) | a[idx + 2].astype(np.int64) << 8
                | a[idx + 3].astype(np.int64) << 16 | a[idx + 4].astype(np.int64) << 24)
        word = np.where(word >= 1 << 31, word - (1 << 32), word)
        return [int(base + i) for i in idx[base + idx + 5 + word == va]]


def decode(data, base):
    d = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    d.detail = True
    ins = list(d.disasm(data, base))
    check(sum(i.size for i in ins) == len(data), "decode extent")
    return ins


def masked_copy(im, a, b):
    """Two FDE bodies equal outside RIP displacements and external rel32 operands."""
    fa, fb = im.fde(a), im.fde(b)
    n = fa["end"] - fa["start"]
    check(fb["end"] - fb["start"] == n, "copy size")
    out = []
    for base in (a, b):
        body = bytearray(im.at(base, n))
        for i in decode(bytes(body), base):
            off = i.address - base
            if any(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP for op in i.operands):
                body[off + i.disp_offset:off + i.disp_offset + 4] = bytes(4)
            elif i.mnemonic in ("call", "jmp") and i.size == 5 and not base <= i.operands[0].imm < base + n:
                body[off + 1:off + 5] = bytes(4)
        out.append(bytes(body))
    check(out[0] == out[1], "callee copies differ")
    return dict(pair=[hex(a), hex(b)], size=n, masked_sha256=sha(out[0]))


def bind(im, va, field, callees, loc_va, target):
    """Name the #115 destination of the RELA field at window offset field['offset']."""
    off, sym, kind = field["offset"], field["symbol"], field["kind"]
    check(field["addend"] == -4 or kind == 2, "addend")
    check(0 <= off <= len(target) - 4, "field extent")
    dest = va + off + 4 + struct.unpack_from("<i", target, off)[0]
    for name, (slot, func) in GOT.items():
        if name in sym:
            check(kind in (9, 41, 42) and dest == slot and im.relative.get(slot) == func, "GOT " + name)
            f = im.fde(func)
            return dict(offset=off, role=name, destination=hex(dest), resolved=hex(func),
                        fde=[hex(f["start"]), hex(f["end"])])
    if sym in ("memcmp", "bcmp"):
        check(kind in (9, 41, 42) and im.globdat.get(dest) == "memcmp", "memcmp GLOB_DAT")
        return dict(offset=off, role="memcmp", destination=hex(dest), dynamic_symbol="memcmp")
    for name, func in callees.items():
        if name in sym:
            check(kind in (2, 4) and dest == func, "direct " + name)
            f = im.fde(func)
            return dict(offset=off, role=name, destination=hex(dest), fde=[hex(f["start"]), hex(f["end"])])
    check(kind == 2 and dest == loc_va and im.location(dest) == LOCATION, "Location")
    return dict(offset=off, role="Location", destination=hex(dest), location=LOCATION)


def unwind(im, va, obj, name):
    """Probe CIE and FDE equal #115's, excluding the FDE's CIE and code pointers."""
    f = im.fde(va)
    check(f["lsda"] is None, "LSDA")
    syms = obj.get_section_by_name(".symtab")
    rel, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
            if syms.get_symbol(r["r_info_sym"])["st_shndx"] not in ("SHN_UNDEF", "SHN_ABS")
            and obj.get_section(syms.get_symbol(r["r_info_sym"])["st_shndx"]).name == ".text." + name]
    eh = obj.get_section_by_name(".eh_frame").data()
    start = rel["r_offset"] - 8
    length = struct.unpack_from("<I", eh, start)[0]
    src, dst = eh[start:start + 4 + length], im.at(f["fde"], 4 + length)
    check(src[:4] == dst[:4] and src[12:] == dst[12:] and struct.unpack_from("<I", src, 12)[0] == SIZE, "FDE")
    cie = start + 4 - struct.unpack_from("<I", eh, start + 4)[0]
    clen = struct.unpack_from("<I", eh, cie)[0]
    check(eh[cie:cie + 4 + clen] == im.at(f["cie"], 4 + clen), "CIE")
    return dict(fde=hex(f["fde"]), cie=hex(f["cie"]), fde_bytes=4 + length, cie_bytes=4 + clen,
                instructions=src[17:].hex())


def objects(folder):
    found = {}
    for p in sorted(folder.glob("probe.probe.*-cgu.*.rcgu.o")):  # not ThinLTO-imported crates
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        for name in ("check_a", "check_b"):
            sec = obj.get_section_by_name(".text." + name)
            if sec is None:
                continue
            check(name not in found, "duplicate " + name)
            table = obj.get_section_by_name(".rela.text." + name)
            syms = obj.get_section(table["sh_link"])
            rels = []
            for r in table.iter_relocations():
                s = syms.get_symbol(r["r_info_sym"])
                label = s.name or obj.get_section(s["st_shndx"]).name
                rels.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=r["r_addend"],
                                 symbol=label))
            found[name] = (sec.data(), sorted(rels, key=lambda x: x["offset"]), obj)
    check(set(found) == {"check_a", "check_b"}, "probe symbols")
    return found


def records(im, bodies, rels):
    out = []
    for va, name, src_off, callees, loc_va in WINDOWS:
        f = im.fde(va)
        check(f["end"] - f["start"] == SIZE, "target FDE size")
        target = im.at(va, SIZE)
        body = bodies[src_off:src_off + SIZE]
        fields = rels[name]
        check(len(fields) == 9, "nine RELA fields")
        check([i.address - va for i in decode(target, va)] == [i.address for i in decode(body, 0)],
              "instruction boundaries")
        stats = compare(body, target, fields)
        check(stats["relocation_qualified"] and not stats["non_relocation_difference_offsets"], "bytes")
        masked = set().union(*(range(x["offset"], x["offset"] + 4) for x in fields))
        for off in sorted(set(range(SIZE)) - masked):
            for bit in range(8):
                changed = bytearray(body)
                changed[off] ^= 1 << bit
                check(not compare(bytes(changed), target, fields)["relocation_qualified"], "bit flip kept")
        callers = im.direct_callers(va)
        check(callers == CALLERS[va], "direct callers")
        out.append(dict(id=PREFIX + format(va, "x"), start=va, end=va + SIZE, probe_symbol=name,
                        source_offset=src_off, source_body_sha256=sha(body), target_body_sha256=sha(target),
                        **stats, flipped_bits=8 * (SIZE - len(masked)),
                        direct_callers=[[hex(c), hex(next(g["start"] for g in im.fdes.values()
                                                          if g["start"] <= c < g["end"]))] for c in callers],
                        relocations=fields,
                        bindings=[bind(im, va, x, callees, loc_va, target) for x in fields]))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    im = Image()
    copies = [masked_copy(im, 0x57f8ff0, 0x24cd450), masked_copy(im, 0x4dc0590, 0x2db0710)]
    if args.build is None:
        doc = json.loads((HERE / "census.json").read_text())
        bodies = (HERE / "bodies.bin").read_bytes()
        check(sha(bodies) == doc["bodies_sha256"] and doc["target"] == DIGEST, "bodies.bin")
        check(doc["callee_copies"] == copies, "callee copies")
        rels = {r["probe_symbol"]: r["relocations"] for r in doc["records"]}
        recs = records(im, bodies, rels)
        for got, want in zip(recs, doc["records"], strict=True):
            check({k: v for k, v in want.items() if k != "unwind"} == got, "census record " + got["id"])
        print("verify OK:", len(recs), "windows,", sum(r["bytes"] for r in recs), "B,",
              sum(r["raw_equal_bytes"] for r in recs), "raw-equal, 0 non-relocation differences,",
              sum(r["flipped_bits"] for r in recs), "single-bit edits rejected")
        return
    a, b = objects(args.build / "a"), objects(args.build / "b")
    for name in a:
        check(a[name][:2] == b[name][:2], "two builds differ: " + name)
    bodies = a["check_a"][0] + a["check_b"][0]
    recs = records(im, bodies, {name: a[name][1] for name in a})
    for r in recs:
        r["unwind"] = unwind(im, r["start"], a[r["probe_symbol"]][2], r["probe_symbol"])
    bad = objects(args.build / "changed")["check_a"]
    diffs = compare(bad[0], im.at(0x5af1960, SIZE), bad[1]) if len(bad[0]) == SIZE else None
    check(diffs is not None and not diffs["relocation_qualified"], "negative control")
    control = dict(edit="declare token after the user check", bytes=len(bad[0]),
                   non_relocation_difference_offsets=diffs["non_relocation_difference_offsets"])
    doc = dict(target=DIGEST, bodies_sha256=sha(bodies), callee_copies=copies, records=recs,
               negative_control=control)
    text = json.dumps(doc, indent=1) + "\n"
    for name, data in (("bodies.bin", bodies), ("census.json", text.encode())):
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, "stale " + name)
        print(name, sha(data))
    for r in recs:
        print(hex(r["start"]), r["probe_symbol"], "bytes", r["bytes"], "raw_equal", r["raw_equal_bytes"],
              "relocation_bytes", r["relocation_bytes"], "qualified", r["relocation_qualified"])
        print("  callers", [c[0] for c in r["direct_callers"]])
        print("  " + ", ".join(x["role"] + " " + x["destination"] for x in r["bindings"]))
    print("callee copies", [(c["pair"], c["size"]) for c in copies])
    print("negative control:", control["edit"], len(control["non_relocation_difference_offsets"]),
          "non-relocation bytes differ")
    print("two builds agree; CIE and FDE instructions equal")


if __name__ == "__main__":
    main()
