"""MIT. Static forward placement of the archived Rust 0x0811 object text."""
import hashlib
import json
import re
import struct
from collections import Counter
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

BASE = 0x38E5D00
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = Path("research/work-items/RE-011-node115-evm-lending-position-38e5d00")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pinned(name, digest):
    data = (SOURCE / name).read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, name)
    return data


def read_at(f, address, size):
    f.seek(address)
    return f.read(size)


def layout(f):
    require(hashlib.file_digest(f, "sha256").hexdigest() == NODE, "node")
    elf = ELFFile(f)
    # This build has .eh_frame at VA == file offset, zPLR with pcrel sdata4.
    frame = 0x121FB90
    _, cie, delta, length, aug, lsda = struct.unpack("<IIiIBi", read_at(f, frame, 21))
    require(frame + 4 - cie == 0x103D604 and frame + 8 + delta == BASE, "FDE")
    require(length == 1964 and aug == 4 and frame + 17 + lsda == 0x2D141C, "LSDA")
    text = elf.get_section_by_name(".text")
    offset = text["sh_offset"] + BASE - text["sh_addr"]
    require(offset == 0x38E4D00, "file offset")
    got = elf.get_section_by_name(".got")
    start = got["sh_addr"]
    slots = {}
    dispatch = []
    for ptr, info, value in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if info == 8:  # R_X86_64_RELATIVE with symbol zero
            if start <= ptr < start + got["sh_size"]:
                slots.setdefault(value, []).append(ptr)
            if ptr == 0x646E738:
                require(value == BASE, "dispatch address")
                dispatch.append(ptr)
    require(dispatch == [0x646E738] and
            int.from_bytes(read_at(f, 0x646E720 - 0x2000, 20), "big") == 0x811, "dispatch")
    return slots, offset, length


def operands(body):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    result = {}
    end = 0
    for i in decoder.disasm(body, BASE):
        end = i.address + i.size - BASE
        if i.mnemonic == "call" and i.imm_size == 4:
            result[i.address - BASE + i.imm_offset] = (4, i)
        elif i.disp_size == 4:
            for op in i.operands:
                if op.type == cs.x86.X86_OP_MEM:
                    if op.mem.base == cs.x86.X86_REG_RIP:
                        result[i.address - BASE + i.disp_offset] = (9, i)
                    elif op.mem.segment == cs.x86.X86_REG_FS:
                        result[i.address - BASE + i.disp_offset] = (23, i)
    require(end == len(body), "decode")
    return result


def place(fields, slots):
    pending = sites.copy()
    out = bytearray(raw)
    rows = []
    for r in fields:
        pos, kind, add = r["offset"], r["kind"], r["addend"]
        require(pos in pending, "field offset")
        expected, insn = pending.pop(pos)
        require(kind == expected and raw[pos:pos+4] == bytes(4), "field kind")
        matches = [v for p, v in bindings.items() if re.fullmatch(p, r["symbol"])]
        require(len(matches) == 1, "symbol")
        dest = matches[0]
        if kind == 23:
            require(dest.startswith("tls:") and add in (0, 8), "TLS")
            base = int(dest[4:])
            value = base + add
        else:
            require(add == -4, "PC addend")
            base = int(dest, 16)
            if kind == 9:
                candidates = slots.get(base, [])
                require(len(candidates) == 1, "GOT uniqueness")
                base = candidates[0]
            value = base + add - (BASE + pos)
        struct.pack_into("<i", out, pos, value)
        rows.append(f"{insn.address:#x} {insn.mnemonic} +{pos:#05x} {kind} {dest} "
                    f"{base:#x} {add:+d} {out[pos:pos+4].hex()}")
    require(not pending, "missing field")
    return out, rows


raw = pinned("bodies.bin", "0428ea867e785962d879a1965e602c12d05c52d68d22ecee3b63e2f47080c3f9")
bindings = json.loads(pinned("cases.json", "49dbd532bf4cef7231d1eb2c1cd2b297b790c73be42ef44de7a4652b183acf99"))["bindings"]
model, = json.loads(pinned("records.json", "f87047381cf3373a97b8096ab16383add9894e140f0a34ed05929927fa9cac38"))["models"]
fields = model["fields"]
sites = operands(raw)
require(Counter(k for k, _ in sites.values()) == {4: 14, 9: 18, 23: 2}, "operand census")
with open("artifacts/node/115/hl-node", "rb") as node:
    slots, offset, length = layout(node)
    require(length == len(raw), "extent")
    placed, rows = place(fields, slots)
    target = read_at(node, offset, length)

print("RE-011 #3918 node115", NODE, "0x38e5d00..0x38e64ac")
print("instruction op field kind binding base addend little_endian")
print(*rows, sep="\n")
for name, body in [("raw", raw), ("placed", placed), ("target", target)]:
    equal = sum(x == y for x, y in zip(body, target, strict=True))
    print(name, hashlib.sha256(body).hexdigest(), f"{equal}/{length}")
require(placed == target, "placement mismatch")

for name, altered, table in [
    ("missing", fields[:-1], slots),
    ("duplicate", fields + fields[:1], slots),
    ("wrong kind", [dict(fields[0], kind=9)] + fields[1:], slots),
    ("ambiguous GOT", fields, {**slots, 0x369A210: [0x64E6498, 0x64E9570]}),
]:
    try:
        place(altered, table)
    except ValueError as error:
        print("rejected", name, error)
    else:
        raise ValueError(name)
for n, field in enumerate(fields):
    altered = fields.copy()
    if field["kind"] == 23:
        altered[n] = dict(field, addend=8 - field["addend"])
    else:
        other = next(r for r in fields if r["kind"] == field["kind"] and r["symbol"] != field["symbol"])
        altered[n] = dict(field, symbol=other["symbol"])
    require(place(altered, slots)[0] != target, "accepted substitution")
print("rejected 32 same-kind symbol substitutions and 2 TLS addend swaps")
