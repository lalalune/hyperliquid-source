"""RE-004 #3908: node #115 lending position values 0x4215360 (667 B).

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
START, SIZE, SYMBOL = 0x4215360, 667, "values"
WINDOW_ID = "node115-re004-bole-pair-values-4215360"
# probe symbol fragment: (GOT slot, R_X86_64_RELATIVE destination), with the expected field count
GOT = {"__udivti3": (0x64dfaf8, 0x63efec0, 2), "token_px": (0x64e78d0, 0x3bf61d0, 2),
       "amount_ntl": (0x64e71b8, 0x434f790, 2), "unwrap_failed": (0x64df830, 0x1680c10, 1)}
UNCAPPED = (0x459f10, b"HYPE", 2)
LOCATION = (0x64768d8, ["l1/src/spot_meta.rs", 119, 33], 1)
CALLERS = [0x3693489]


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
        self.relative = {}
        for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
            if r["r_info_type"] == 8:
                self.relative[r["r_offset"]] = r["r_addend"]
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


def masked_body(im, base):
    """An FDE body with RIP displacements and external rel32 operands zeroed."""
    body = bytearray(im.at(base, SIZE))
    d = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    d.detail = True
    for i in d.disasm(bytes(body), base):
        off = i.address - base
        if any(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP for op in i.operands):
            body[off + i.disp_offset:off + i.disp_offset + 4] = bytes(4)
        elif i.mnemonic in ("call", "jmp") and i.size == 5 and not base <= i.operands[0].imm < base + SIZE:
            body[off + 1:off + 5] = bytes(4)
    return bytes(body)


def decode(data, base):
    d = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    ins = list(d.disasm(data, base))
    check(sum(i.size for i in ins) == len(data), "decode extent")
    return ins


def bind(im, field, target):
    """Name the #115 destination of the RELA field at window offset field['offset']."""
    off, sym, kind = field["offset"], field["symbol"], field["kind"]
    check(field["addend"] == -4 and field["width"] == 4, "addend")
    check(0 <= off <= len(target) - 4, "field extent")
    dest = START + off + 4 + struct.unpack_from("<i", target, off)[0]
    for name, (slot, func, _) in GOT.items():
        if name in sym:
            check(kind in (9, 41, 42) and dest == slot and im.relative.get(slot) == func, "GOT " + name)
            f = im.fde(func)
            return dict(offset=off, role=name, destination=hex(dest), resolved=hex(func),
                        fde=[hex(f["start"]), hex(f["end"])])
    check(kind == 2, "PC32 " + sym)
    if field.get("data") == UNCAPPED[1].hex():
        check(dest == UNCAPPED[0] and im.at(dest, 4) == UNCAPPED[1], "HYPE bytes")
        return dict(offset=off, role="uncapped name", destination=hex(dest), bytes=UNCAPPED[1].decode())
    check(dest == LOCATION[0] and im.location(dest) == LOCATION[1], "Location")
    return dict(offset=off, role="Location", destination=hex(dest), location=LOCATION[1])


def unwind(im, obj):
    """Probe CIE equals #115's. The FDEs have the same range, augmentation and CFA
    program; they may differ only in the CIE and code pointers and in trailing
    DW_CFA_nop padding."""
    f = im.fde(START)
    check(f["lsda"] is None, "LSDA")
    syms = obj.get_section_by_name(".symtab")
    rel, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
            if syms.get_symbol(r["r_info_sym"])["st_shndx"] not in ("SHN_UNDEF", "SHN_ABS")
            and obj.get_section(syms.get_symbol(r["r_info_sym"])["st_shndx"]).name == ".text." + SYMBOL]
    eh = obj.get_section_by_name(".eh_frame").data()
    start = rel["r_offset"] - 8
    length = struct.unpack_from("<I", eh, start)[0]
    tlength = struct.unpack_from("<I", im.at(f["fde"], 4))[0]
    src, dst = eh[start:start + 4 + length], im.at(f["fde"], 4 + tlength)
    check(struct.unpack_from("<I", src, 12)[0] == SIZE == struct.unpack_from("<I", dst, 12)[0], "FDE range")
    check(src[16] == dst[16] == 0, "FDE augmentation")
    a, b = src[17:], dst[17:]
    n = min(len(a), len(b))
    check(a[:n] == b[:n] and not a[n:].strip(b"\0") and not b[n:].strip(b"\0"), "FDE instructions")
    cie = start + 4 - struct.unpack_from("<I", eh, start + 4)[0]
    clen = struct.unpack_from("<I", eh, cie)[0]
    check(eh[cie:cie + 4 + clen] == im.at(f["cie"], 4 + clen), "CIE")
    return dict(fde=hex(f["fde"]), cie=hex(f["cie"]), fde_bytes=4 + tlength, probe_fde_bytes=4 + length,
                cie_bytes=4 + clen, instructions=b.hex())


def objects(folder):
    """The probe's post-ThinLTO object holding .text.values, and its RELA fields.

    A PC32 field whose symbol is read-only data defined in any probe unit records
    its first four bytes as "data"; the static name sits in another unit.
    """
    units = [ELFFile(io.BytesIO(p.read_bytes()))  # not ThinLTO-imported crates
             for p in sorted(folder.glob("probe.probe.*-cgu.*.rcgu.o"))]
    defined = {}
    for obj in units:
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if s.name and s["st_shndx"] not in ("SHN_UNDEF", "SHN_ABS", "SHN_COMMON"):
                sec = obj.get_section(s["st_shndx"])
                if sec["sh_type"] == "SHT_PROGBITS" and sec.name.startswith(".rodata"):
                    defined[s.name] = sec.data()[s["st_value"]:s["st_value"] + 4].hex()
    found = []
    for obj in units:
        sec = obj.get_section_by_name(".text." + SYMBOL)
        if sec is None:
            continue
        table = obj.get_section_by_name(".rela.text." + SYMBOL)
        syms = obj.get_section(table["sh_link"])
        rels = []
        for r in table.iter_relocations():
            s = syms.get_symbol(r["r_info_sym"])
            field = dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=r["r_addend"],
                         symbol=s.name or obj.get_section(s["st_shndx"]).name)
            if r["r_info_type"] == 2 and s.name in defined:
                field["data"] = defined[s.name]
            rels.append(field)
        found.append((sec.data(), sorted(rels, key=lambda x: x["offset"]), obj))
    check(len(found) == 1, "one probe object defines " + SYMBOL)
    return found[0]


def record(im, body, fields):
    f = im.fde(START)
    check(f["end"] - f["start"] == SIZE and len(body) == SIZE, "FDE size")
    target = im.at(START, SIZE)
    check(len(fields) == 10, "ten RELA fields")
    check([i.address - START for i in decode(target, START)] == [i.address for i in decode(body, 0)],
          "instruction boundaries")
    stats = compare(body, target, fields)
    check(stats["relocation_qualified"] and not stats["non_relocation_difference_offsets"], "bytes")
    masked = set().union(*(range(x["offset"], x["offset"] + 4) for x in fields))
    for off in sorted(set(range(SIZE)) - masked):
        for bit in range(8):
            changed = bytearray(body)
            changed[off] ^= 1 << bit
            check(not compare(bytes(changed), target, fields)["relocation_qualified"], "bit flip kept")
    bindings = [bind(im, x, target) for x in fields]
    roles = [b["role"] for b in bindings]
    want = {**{k: v[2] for k, v in GOT.items()}, "uncapped name": UNCAPPED[2], "Location": LOCATION[2]}
    check({r: roles.count(r) for r in set(roles)} == want, "binding roles")
    callers = im.direct_callers(START)
    check(callers == CALLERS, "direct callers")
    same_size = [g["start"] for g in im.fdes.values() if g["end"] - g["start"] == SIZE and g["start"] != START]
    copies = [hex(g) for g in same_size if masked_body(im, g) == masked_body(im, START)]
    check(not copies, "no masked copy")
    return dict(id=WINDOW_ID, start=START, end=START + SIZE, probe_symbol=SYMBOL, source_offset=0,
                source_body_sha256=sha(body), target_body_sha256=sha(target), **stats,
                flipped_bits=8 * (SIZE - len(masked)),
                direct_callers=[[hex(c), hex(next(g["start"] for g in im.fdes.values()
                                                  if g["start"] <= c < g["end"]))] for c in callers],
                same_size_fdes=len(same_size), masked_copies=copies,
                relocations=fields, bindings=bindings)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    im = Image()
    if args.build is None:
        doc = json.loads((HERE / "census.json").read_text())
        body = (HERE / "bodies.bin").read_bytes()
        check(sha(body) == doc["bodies_sha256"] and doc["target"] == DIGEST, "bodies.bin")
        want, = doc["records"]
        got = record(im, body, want["relocations"])
        check({k: v for k, v in want.items() if k != "unwind"} == got, "census record")
        print("verify OK: 1 window,", got["bytes"], "B,", got["raw_equal_bytes"],
              "raw-equal, 0 non-relocation differences,", got["flipped_bits"], "single-bit edits rejected")
        return
    a, b = objects(args.build / "a"), objects(args.build / "b")
    check(a[:2] == b[:2], "two builds differ")
    rec = record(im, a[0], a[1])
    rec["unwind"] = unwind(im, a[2])
    bad = objects(args.build / "changed")
    diffs = compare(bad[0], im.at(START, SIZE), bad[1]) if len(bad[0]) == SIZE else None
    check(diffs is None or not diffs["relocation_qualified"], "negative control")
    control = dict(edit="compute the supply lane before the borrow lane", bytes=len(bad[0]),
                   relocation_qualified=False)
    one = objects(args.build / "single")
    check(len(one[0]) != SIZE and not any(x.get("data") == UNCAPPED[1].hex() for x in one[1])
          and UNCAPPED[1] in one[0], "one-CGU control")
    single = dict(edit="codegen-units=1", bytes=len(one[0]), relocation_fields=len(one[1]),
                  uncapped_name="immediate operand, no data relocation")
    doc = dict(target=DIGEST, bodies_sha256=sha(a[0]), records=[rec], negative_control=control,
               single_unit_control=single)
    text = json.dumps(doc, indent=1) + "\n"
    for name, data in (("bodies.bin", a[0]), ("census.json", text.encode())):
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, "stale " + name)
        print(name, sha(data))
    print(hex(rec["start"]), rec["probe_symbol"], "bytes", rec["bytes"], "raw_equal", rec["raw_equal_bytes"],
          "relocation_bytes", rec["relocation_bytes"], "qualified", rec["relocation_qualified"])
    print("  callers", [c[0] for c in rec["direct_callers"]])
    print("  " + ", ".join(x["role"] + " " + x["destination"] for x in rec["bindings"]))
    print("negative control:", control["edit"], "gives", control["bytes"], "bytes, not relocation-qualified")
    print("one-CGU control:", single["bytes"], "bytes,", single["relocation_fields"], "fields, HYPE",
          single["uncapped_name"])
    u = rec["unwind"]
    print("two builds agree; CIE equal; FDE CFA program equal,", u["probe_fde_bytes"], "and", u["fde_bytes"],
          "FDE bytes with padding")


if __name__ == "__main__":
    main()
