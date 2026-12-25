# SPDX-License-Identifier: MIT
"""Predict risk fields from other functions. No target execution or code rewriting."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "RE-007-node115-asset-notional-folds"
MAPPED, PRE, CLAMP = 0x37c0fd0, 0x44868f0, 0x38ba5d0
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def objects():
    found = {}
    for path in sorted(Path("work/r071/release/deps").glob("notionals-*.notionals.*.rcgu.o")):
        with path.open("rb") as f:
            e = ELFFile(f)
            for rel in e.iter_sections():
                if not rel.name.startswith(".rela.text.") or not any(
                        s in rel.name for s in ("8try_fold17h", "6at_cap17h")):
                    continue
                sec = e.get_section(rel["sh_info"])
                syms = e.get_section(rel["sh_link"])
                rows = []
                for r in rel.iter_relocations():
                    sym = syms.get_symbol(r["r_info_sym"])
                    idx = sym["st_shndx"]
                    name, data = sym.name, b""
                    if isinstance(idx, int):
                        dest = e.get_section(idx)
                        name = name or dest.name
                        if not dest.name.startswith(".text"):
                            data = dest.data()[sym["st_value"]:]
                    rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], name, data))
                role = "cap" if "6at_cap" in rel.name else {7: "cached", 8: "mapped"}[len(rows)]
                check(role not in found, "duplicate object, clean work/r071")
                found[role] = sec.name, sec.data(), rows
    return found


def read(va, n, section=".text"):
    s = elf.get_section_by_name(section)
    off = va - s["sh_addr"]
    check(0 <= off <= s["sh_size"] - n, section)
    pos = s["sh_offset"] + off
    return image[pos:pos+n]


def frame(start):
    rec = fdes[start]
    code = read(start, rec["end"] - start)
    ins = {i.address: i for i in md.disasm(code, start)}
    check(sum(i.size for i in ins.values()) == len(code), "decode")
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            check(dest in ins or dest in fdes, "branch boundary")
    print(f'FDE {rec["fde"]:x} [{start:x},{rec["end"]:x}) {len(ins)} insns sha256={sha(code)}')
    return code, ins


def ref(i):
    if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
        return i.operands[0].imm
    mem, = [o.mem for o in i.operands if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP]
    return i.address + i.size + mem.disp


def peer(ins, site, op):
    i = ins[site]
    check(i.mnemonic == op, "peer opcode")
    value = ref(i)
    print(f"peer {site:x} {op} -> {value:x}")
    return value


def location(va, path, line, column):
    n, l, c = struct.unpack("<QII", read(va+8, 16, ".data.rel.ro"))
    raw = read(dyn[va], n, ".rodata")
    check((raw, l, c) == (path, line, column), "Location")
    print(f"RELATIVE {va:x} -> {dyn[va]:x} {raw.decode()}:{l}:{c}")


def fields(code, start, rows):
    by_offset = {}
    for i in md.disasm(code, start):
        if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
            by_offset[i.address-start+i.imm_offset] = (i, 4)
        elif any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands):
            by_offset[i.address-start+i.disp_offset] = (i, 9 if i.mnemonic == "call" else 2)
    check(sorted(by_offset) == [r[0] for r in rows], "relocation census")
    for off, kind, add, name, data in rows:
        i, expected = by_offset[off]
        check(kind == expected and add == -4 and i.address+i.size == start+off+4, "field shape")
        check(code[off:off+4] == bytes(4), "RELA placeholder")
        yield i


def compare(src, target, base, rows, bindings):
    check(len(src) == len(target), "extent")
    cursor = 0
    for (off, kind, add, name, data), dest in zip(rows, bindings, strict=True):
        check(src[cursor:off] == target[cursor:off], "ordinary bytes")
        expected = struct.pack("<i", dest + add - (base + off))
        check(target[off:off+4] == expected, "displacement")
        cursor = off + 4
    check(src[cursor:] == target[cursor:], "ordinary bytes")


def reject(label, args, message):
    try:
        compare(*args)
    except ValueError as err:
        check(str(err) == message, label)
        print("rejected", label, message)
        return
    raise ValueError("accepted " + label)


def prove(role, base, bindings, wrong):
    name, src, rows = obj[role]
    list(fields(src, base, rows))
    target, _ = frame(base)
    args = (src, target, base, rows, bindings)
    compare(*args)
    print(role, name, "unplaced_hex", src.hex())
    for (off, kind, add, symbol, _), dest in zip(rows, bindings, strict=True):
        print(f"+{off:x} type={kind} A={add} {symbol} -> {dest:x} predicted={dest+add-base-off:+d}")
    raw = sum(a == b for a, b in zip(src, target))
    print(f"{role} raw={raw}/{len(src)} RELA={len(rows)} predicted_equal={len(src)}/{len(src)}")
    for off, *_ in rows:
        bad = bytearray(target)
        bad[off] ^= 1
        reject(f"{role}+{off:x}", (src, bad, *args[2:]), "displacement")
    bad = bytes([target[0] ^ 1]) + target[1:]
    reject(role+" opcode", (src, bad, *args[2:]), "ordinary bytes")
    for index, value in wrong:
        bad = bindings.copy()
        bad[index] = value
        reject(f"{role} alternative {value:x}", (*args[:-1], bad), "displacement")


print("capstone", cs.__version__, "pyelftools", elftools.__version__)
node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
check(sha(image) == SHA, "target")
print("node115", SHA)
elf = ELFFile(node.open("rb"))
dyn = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
fdes = {f["start"]: f for f in eh_frame_records(image)[1]}
obj = objects()
registered = bytes.fromhex((OLD / "source.hex").read_text())
for role, off in (("mapped", 0), ("cached", 861), ("cap", 861+616+254)):
    src = obj[role][1]
    check(src == registered[off:off+len(src)], "registered source "+role)

# Resolve all shared symbols from the other monomorphization alone.
mapped, mi = frame(MAPPED)
_, src, rows = obj["mapped"]
shared = {}
print("mapped unplaced_hex", src.hex())
for i, row in zip(fields(src, MAPPED, rows), rows, strict=True):
    dest = peer(mi, i.address, i.mnemonic)
    print(f"+{row[0]:x} type={row[1]} A={row[2]} {row[3]}")
    check(shared.setdefault(row[3], dest) == dest, "peer disagreement")
compare(src, mapped, MAPPED, rows, [shared[r[3]] for r in rows])
cached = [shared[r[3]] for r in obj["cached"][2]]
search, asset, mul, asset2, add, mark, bounds = cached
check(asset == asset2, "asset location")
location(asset, b"l1/src/asset/pdi.rs", 32, 14)
oracle = b"l1/src/clearinghouse/oracle/oracle.rs"
location(mark, oracle, 433, 18)
_, pi = frame(PRE)
_, ci = frame(CLAMP)
cap_slot = peer(pi, 0x4486970, "call")
cap_base = dyn[cap_slot]
cached_base = peer(pi, 0x4487492, "call")
check(peer(pi, 0x4486e8a, "call") == search, "search peer")
factor = peer(ci, 0x38baa33, "minsd")
inf, limit, limit2, below = [peer(pi, site, op) for site, op in (
    (0x4486c5c, "ucomisd"), (0x4486c66, "ucomisd"), (0x4486c70, "movsd"), (0x4486c83, "ucomisd"))]
scale = [factor, inf, limit, limit2, below]
msg, vt, qty, unwrap, mark2, bounds2 = [peer(pi, site, op) for site, op in (
    (0x4487504, "lea"), (0x448750b, "lea"), (0x4487512, "lea"), (0x4487523, "call"),
    (0x4487562, "lea"), (0x448756c, "call"))]
check(bounds2 == bounds and mark != mark2, "distinct oracle copies")
location(mark2, oracle, 433, 18)
location(qty, b"l1/src/qtys/mod.rs", 847, 1)
for slot in (cap_slot, mul, add, bounds, unwrap, vt+24):
    print(f"RELATIVE {slot:x} -> {dyn[slot]:x}")
    if slot != cap_slot:
        frame(dyn[slot])
frame(search)
cap = [search, search, *scale, cached_base, *scale, msg, vt, qty, unwrap, mark2, bounds]
cr = obj["cap"][2]
check(cr[17][3] == obj["cached"][2][5][3], "same source location symbol")
check(cr[18][3] == obj["cached"][2][6][3], "bounds symbol")
check("unwrap_failed" in cr[16][3], "unwrap symbol")
check(cr[7][3] == obj["cached"][0], "caller symbol")
check(all(cr[i][3] == obj["cached"][2][0][3] for i in (0, 1)), "search symbol")
for i in [*range(2, 7), *range(8, 13), 13, 14]:
    n = 8 if i < 13 else (43 if i == 13 else 24)
    check(cr[i][4][:n] == read(cap[i], n, ".rodata" if i != 14 else ".data.rel.ro"), "literal")
alt = 0x456178
check(read(alt, 8, ".rodata") == read(factor, 8, ".rodata") == struct.pack("<d", 0.9), "duplicate factor")
prove("cached", cached_base, cached, [(5, mark2)])
prove("cap", cap_base, cap, [(2, alt), (17, mark), (7, MAPPED)])
