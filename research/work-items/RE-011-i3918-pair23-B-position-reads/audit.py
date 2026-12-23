"""RE-011 #3918. Static #115 position read evidence. Run at repository root."""
import hashlib
import json
import re
from pathlib import Path
import struct
import sys

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

sys.path.insert(0, str(Path("tools").resolve()))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

if not __debug__:
    raise RuntimeError("audit requires assertions")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = Path("artifacts/node/115/hl-node")
PRIOR = Path("research/work-items/RE-011-node115-position-38bebf0")
TABLE = 0x646E4E0
H = 0x38BEBF0
READS = (0x38E1060, 0x38E41F0)
# These include the caller, error constructors, user lookup, position map, both
# resolver paths, user initialization and built-in table initialization.
STARTS = (0x38BE030, *READS, 0x38984A0, 0x38988B0, H, 0x4716BE0, 0x4717440,
          0x3EE6740, 0x44DD1B0, 0x44E9F40, 0x42051D0, 0x455CB20, 0x420ADB0,
          0x3C43150, 0x4556C50, 0x38DF550, 0x38DFB50)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def offset(va, n=1):
    matches = [s["offset"] + va - s["address"] for s in secs
               if s["type"] != 8 and s["flags"] & 2 and
               s["address"] <= va and va + n <= s["address"] + s["size"]]
    assert len(matches) == 1, hex(va)
    return matches[0]


def at(va, n):
    p = offset(va, n)
    return data[p:p+n]


def unpack(va, fmt):
    return struct.unpack(fmt, at(va, struct.calcsize(fmt)))


def rip(i):
    ops = [o.mem for o in i.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
    assert len(ops) == 1
    return i.address + i.size + ops[0].disp


def imm(va):
    op = insns[va].operands[-1]
    assert op.type == X86_OP_IMM, hex(va)
    return op.imm


def audit_code():
    engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    engine.detail = True
    found = {}
    for va in STARTS:
        end, fde, cie, lsda = frames[va]
        body = at(va, end - va)
        ops = list(engine.disasm(body, va))
        assert sum(i.size for i in ops) == end - va
        print(f"FDE {va:#x}..{end:#x} file={offset(va):#x} size={len(body)} "
              f"fde={fde:#x} cie={cie:#x} lsda={lsda or 0:#x} sha256={sha(body)}")
        local = {i.address for i in ops}
        for i in ops:
            dest = ""
            if any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands):
                cell = rip(i)
                dest = f" => {cell:#x}"
                if cell in rel:
                    dest += f" RELATIVE {rel[cell]:#x}"
            if (i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL)) and i.operands[0].type == X86_OP_IMM:
                target = i.operands[0].imm
                if va <= target < end:
                    assert target in local
            found[i.address] = i
            # Preserve both full callbacks, complete state path, selected dispatcher
            # and data-flow slices. Other bodies retain all calls and RIP xrefs.
            if (va in (*READS, H, 0x42051D0, 0x420ADB0, 0x3C43150, 0x4716BE0, 0x3EE6740,
                       0x44E9F40, 0x44DD1B0, 0x38DF550, 0x4556C50, 0x455CB20)
                    or va == 0x38DFB50 and i.address < 0x38DFD47
                    or va == 0x38BE030 and (i.address < 0x38BE087 or i.address >= 0x38BE393)
                    or dest or i.mnemonic == "call"):
                print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}{dest}".rstrip())
    return found


def check_edges(relative):
    # Check displacement-derived operands, table addends and types separately.
    for index, (suffix, start) in enumerate(zip((0x800, 0x813), READS)):
        va = TABLE + 32 * index
        assert at(va, 20) == suffix.to_bytes(20, "big")
        assert imm((0x38BE044, 0x38BE074)[index]) == int.from_bytes(at(va + 16, 4), "little")
        assert rip(insns[imm((0x38BE06A, 0x38BE081)[index])]) == va
        assert relative[va + 24] == start
        assert imm((0x38E139A, 0x38E44D2)[index]) == H
        decoder = imm((0x38E1603, 0x38E4735)[index])
        assert decoder == (0x38984A0, 0x38988B0)[index]
        assert at(rip(insns[decoder + 0x8e]), 16) == (b"(address,uint16)", b"(address,uint32)")[index]
        assert imm(start + 0x11) == 2000 and imm(start + 0x28) == 1000
        assert imm((0x38E156E, 0x38E46A0)[index]) == 6280
    assert insns[0x38BE477].operands[0].mem.disp == 24
    for va, to in ((0x38BEC8B, 0x4716BE0), (0x4716C52, 0x4717440), (0x4716C76, 0x3EE6740),
                   (0x420528B, 0x455CB20), (0x42052C8, 0x420ADB0), (0x3C4322C, 0x4556C50)):
        assert imm(va) == to
    for va, to in ((0x38BECB5, 0x42051D0), (0x420AE0C, 0x3C43150),
                   (0x38BECA1, 0x44E9F40), (0x3C4317B, 0x38DFB50)):
        assert relative[rip(insns[va])] == to
    assert relative[rip(insns[0x38BEE28]) + 24] == 0x44DD1B0
    assert relative[rip(insns[0x3C432BB]) + 24] == 0x38DF550


def check_locations():
    for operand, path, line, col in (
        (0x38BED83, "l1/src/dex_registry/clearinghouses.rs", 11, 29),
        (0x38BEE2F, "library/std/src/sync/once.rs", 219, 20),
        (0x3C432C2, "library/std/src/sync/once.rs", 219, 20),
        (0x420AF3C, "l1/src/perp_meta.rs", 163, 38),
        (0x3C432E7, "l1/src/perp_meta.rs", 247, 72),
    ):
        cell = rip(insns[operand])
        length, ln, column = unpack(cell + 8, "<QII")
        filename = at(rel[cell], length).decode()
        assert filename.endswith(path) and (ln, column) == (line, col)
        print(f"location {cell:#x} {at(cell,24).hex()} RELATIVE {rel[cell]:#x} {filename}:{ln}:{column}")
    cell = rip(insns[0x38BED7C])
    assert unpack(cell+8, "<QQ") == (112, 16)
    assert rel[cell] == imm(0x38BEC48) == 0x44E0810 and rel[cell+24] == 0x46EF6D0
    print(f"vtable {cell:#x} {at(cell,32).hex()} drop={rel[cell]:#x} method={rel[cell+24]:#x}")


def compare_helper(target, obj, fields):
    # This replays the pre-existing masks only. No slot is filled with target bytes.
    assert len(obj) == len(target) == frames[H][0] - H
    remaining = set(range(len(obj)))
    destinations = {}
    for f in fields:
        n = f["offset"]
        assert f["kind"] in {2, 4, 9} and f["width"] == 4 and obj[n:n+4] == bytes(4)
        for j in range(n, n+4):
            remaining.remove(j)
        dst = H + n + struct.unpack_from("<i", target, n)[0] - f["addend"]
        name = f["object_symbol"]
        assert destinations.setdefault(name, dst) == dst
    assert all(obj[j] == target[j] for j in remaining)
    assert len(destinations) == len(set(destinations.values())) == 16
    return sum(a == b for a, b in zip(obj, target)), len(remaining)


def reject(fn, *args):
    try:
        fn(*args)
    except AssertionError:
        return
    raise AssertionError(f"negative control passed {fn.__name__}")


def caller_evidence():
    # Search all .text offsets first, including bytes that might be part of
    # operands. Require every candidate to be a real call in the decoded FDEs.
    text = next(s for s in secs if s["name"] == ".text")
    dests = {*READS, H}
    pairs = []
    end = text["offset"] + text["size"]
    for m in re.compile(rb"[\xe8\xe9]").finditer(data, text["offset"], end-4):
        p = m.start()
        va = text["address"] + p - text["offset"]
        dst = va + 5 + struct.unpack_from("<i", data, p+1)[0]
        if dst in dests:
            assert insns[va].mnemonic == "call" and imm(va) == dst
            pairs.append((hex(va), hex(dst)))
    assert pairs == [("0x38e139a", hex(H)), ("0x38e44d2", hex(H))]
    refs = [(v, rel[v]) for v in sorted(rel) if rel[v] in dests]
    assert refs == [(TABLE+24, READS[0]), (TABLE+56, READS[1])]
    print(".text direct E8/E9", pairs)
    print(".rela.dyn incoming RELATIVE", [(hex(k), hex(v)) for k, v in refs])
    total = 0
    keys = []
    for n in range(21):
        slot = TABLE + 32*n
        key = int.from_bytes(at(slot, 20), "big")
        dest = rel[slot+24]
        size = frames[dest][0] - dest
        assert size > 0
        print(f"read {key:#06x} slot={slot+24:#x} FDE={dest:#x} bytes={size}")
        total += size
        keys.append(key)
    assert sorted(keys) == list(range(0x800, 0x815))
    assert len(handler_starts) == 21
    print("read FDE bytes", total)


def evidence():
    caller_evidence()
    check_edges(rel)
    check_locations()
    for va in (TABLE, TABLE + 32, 0x458820, 0x64FDA80, 0x64FB8F0):
        print(f"data {va:#x} file={offset(va):#x} {at(va,32).hex()}")
    for slot in (TABLE + 24, TABLE + 56, 0x64E7B48, 0x64E6DC0, 0x64FDA80,
                 0x64FB8F0, 0x648C4B0, 0x646EA28):
        print(f"RELA {slot:#x} {relraw[slot].hex()} -> {rel[slot]:#x}")
        reject(check_edges, {**rel, slot: rel[slot]+1})
    # The source of the limit and default is the selected first-tier code.
    lim, default, cap = imm(0x3C4315D), imm(0x420AE2A), imm(0x420AEE6)
    assert (lim, default, cap) == (50, 3, 20) and imm(0x420AEE4) == cap
    assert unpack(0x458820, "<QQQQ") == (0, 8, 0, 0)
    assert imm(0x38DFBE6) == 1 and imm(0x38DFC38) == 255
    assert imm(0x38BEC38) == 0x510 and imm(0x38BEC58) == 10000
    assert imm(0x44E9F4B) == imm(0x4205309) == 0 and imm(0x44E9F52) == 8
    print("builtin projection", [default] + [min(n, cap) for n in range(1, lim)])
    target = at(H, frames[H][0] - H)
    obj = (PRIOR / "object-body.bin").read_bytes()
    record = json.loads((PRIOR / "object.json").read_text())["object"]
    assert obj == bytes.fromhex(record["hex"])
    fields = record["relocations"]
    raw, fixed = compare_helper(target, obj, fields)
    assert (raw, fixed, len(fields)) == (567, 559, 23)
    print(f"prior helper {sha(obj)} raw={raw}/{len(obj)} outside_23_fields={fixed}/{fixed}")
    reject(compare_helper, target, bytes([obj[0] ^ 1]) + obj[1:], fields)
    reject(compare_helper, target, obj[:-1], fields)
    reject(compare_helper, target, obj, fields[1:])
    bad = bytearray(target)
    bad[fields[0]["offset"]] ^= 1
    reject(compare_helper, bad, obj, fields)
    print("controls rejected: 8 shifted RELATIVE destinations, non-operand flip, truncation, "
          "omitted mask, inconsistent repeated symbol")


data = NODE.read_bytes()
assert sha(data) == SHA
print("RE-011 #3918 Linux x86-64 #115", SHA, "Capstone", cs.__version__)
secs = sections(data)
rela = next(s for s in secs if s["name"] == ".rela.dyn")
rel, relraw = {}, {}
for p in range(rela["offset"], rela["offset"] + rela["size"], 24):
    va, kind, addend = struct.unpack_from("<QQq", data, p)
    if kind == 8:
        rel[va] = addend
        relraw[va] = data[p:p+24]
handler_starts = {rel[TABLE + 32*n + 24] for n in range(21)}
selected = set(STARTS) | handler_starts
frames = {f["start"]: (f["end"], f["fde"], f["cie"], f["lsda"])
          for f in eh_frame_records(data, secs)[1] if f["start"] in selected}
insns = audit_code()
evidence()
