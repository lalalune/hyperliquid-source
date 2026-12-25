"""Offline #115 trailingStop px call, relocation and normal-return audit."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records, sections

if not __debug__:
    raise RuntimeError("requires assertions")
binary = Path("artifacts/node/115/hl-node")
data = binary.read_bytes()
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(data).hexdigest() == sha
print(sha, sys.version.split()[0], "capstone", cs.__version__)
secs = sections(data)


def read(va, n):
    s, = [s for s in secs if s["flags"] & 2 and s["type"] != 8
          and s["address"] <= va and va+n <= s["address"]+s["size"]]
    off = s["offset"] + va - s["address"]
    return data[off:off+n]


px = 0x4598b80
parent = 0x46d4190
panic = 0x1681da0
reserve = 0x43bd910
escape = 0x46708b0
wanted = {px, parent, panic, reserve, escape}
frames = [f for f in eh_frame_records(data, secs)[1] if f["start"] in wanted]
assert len(frames) == len(wanted) and {f["start"] for f in frames} == wanted
windows = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
for f in frames:
    start, end = f["start"], f["end"]
    w, = [w for w in windows if w["start"] == start and w["target"] == "node115"]
    assert end == w["end"]
    h = hashlib.sha256(read(start, end-start)).hexdigest()
    assert h == w["target_body_sha256"]
    print("FDE", hex(start), hex(end), hex(f["fde"]), w["id"], h)

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(buf, base):
    ins = list(md.disasm(buf, base))
    assert sum(i.size for i in ins) == len(buf)
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}".rstrip())


caller = decode(read(parent+834, 49), parent+834)
for i in caller:
    show(i)
assert caller[4].address + caller[4].size + caller[4].disp == 0x7da64f
assert read(0x7da64f, 2) == b"px" and caller[5].op_str == "edx, 2"
assert caller[7].mnemonic == "call" and caller[7].operands[0].imm == px
assert [i.bytes.hex() for i in caller[8:]] == ["4885c0", "0f8528030000", "e948020000"]

archive = Path("research/work-items/RE-010-alt-action-serializers")
doc = json.loads((archive / "comparison.json").read_bytes())
assert doc["target_sha256"] == sha
row, = [r for r in doc["records"] if r["start"] == px]
off = row["source_offset"]
assert row["end"] == px + 977
src = (archive / "bodies.bin").read_bytes()[off:off+977]
assert hashlib.sha256(src).hexdigest() == row["source_body_sha256"]
body = read(px, 977)
refs = row["relocations"]
mask = {k for r in refs for k in range(r["offset"], r["offset"]+4)}
assert len(refs) == 17 and len(mask) == 68
assert all(src[k] == body[k] for k in range(977) if k not in mask)
print("source", row["source_body_sha256"], "raw", sum(a == b for a,b in zip(src,body)), "/977, unmasked 909/909")

slots = {0x64df508: "memcpy@GLIBC_2.14", 0x64df520: "1681da0",
         0x6493878: "449ad3", 0x64df6b8: "1680e80"}
for line in subprocess.check_output(["readelf", "-Wr", binary], text=True).splitlines():
    fields = line.split()
    if not fields or len(fields[0]) != 16:
        continue
    slot = int(fields[0], 16)
    if slot in slots:
        expected = slots.pop(slot)
        if expected.startswith("memcpy"):
            assert fields[2:5] == ["R_X86_64_GLOB_DAT", "0000000000000000", expected]
        else:
            assert fields[2:] == ["R_X86_64_RELATIVE", expected]
        print(line)
assert not slots
assert struct.unpack("<QII", read(0x6493880, 16)) == (59, 2022, 9)
assert read(0x449ad3, 59).endswith(b"/serde_json/src/ser.rs")
print("serde_json/src/ser.rs:2022:9", read(0x6493878, 24).hex())
for i in decode(read(panic, 25), panic):
    show(i)
assert read(0x46eadd, 28) == b"attempt to add with overflow"


def destinations(buf):
    actual = {}
    for i in decode(buf, px):
        if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
            actual[i.address-px+i.imm_offset] = (4, i.operands[0].imm)
        elif any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                 for o in i.operands):
            actual[i.address-px+i.disp_offset] = (2 if i.mnemonic == "lea" else 9,
                                                  i.address+i.size+i.disp)
    names = {reserve: "do_reserve_and_handle", escape: "format_escaped_str_contents",
             0x64df508: "memcpy", 0x64df520: "panic_const_add_overflow"}
    for r, (kind, name) in zip(refs, row["refers"], strict=True):
        typ, dst = actual.pop(r["offset"])
        assert (typ, 4, -4) == (r["kind"], r["width"], r["addend"])
        if kind == "data":
            assert dst == 0x6493878
        else:
            assert dst in names and name.endswith(names[dst])
    assert not actual


def overflow(buf):
    # Straight-line prefix before any serializer or output write.
    ins = decode(buf, px)
    assert [i.mnemonic for i in ins[:10]] == ["push"]*6 + ["sub", "mov", "cmp", "je"]
    assert ins[7].op_str == "rbp, qword ptr [rdi + 0x18]"
    assert ins[8].bytes.hex() == "4883fdff"
    assert ins[9].operands[0].imm == 0x4598f44
    assert [i.mnemonic for i in ins[-2:]] == ["lea", "call"]
    assert ins[-2].address == 0x4598f44 and ins[-2].op_str.startswith("rdi, ")
    assert ins[14].op_str == "rbx, qword ptr [rdi]"
    assert ins[15].op_str == "r12, [rbp + 1]"
    assert ins[16].op_str == "qword ptr [rdi + 0x18], r12"
    for depth in (0, 2**64-2, 2**64-1):
        print("depth", depth, "panic" if depth == 2**64-1 else depth+1)


def returns(buf):
    # Explore both successors of every conditional, tracking a known-zero RAX.
    ins = {i.address: i for i in decode(buf, px)}
    todo = [(px, False)]
    seen = set()
    exits = set()
    while todo:
        pc, zero = todo.pop()
        if (pc, zero) in seen:
            continue
        seen.add((pc, zero))
        i = ins[pc]
        if i.mnemonic == "ret":
            assert zero
            exits.add(pc)
            continue
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            todo.append((i.operands[0].imm, zero))
            if i.mnemonic == "jmp":
                continue
        if i.mnemonic == "call" or any(i.reg_name(r) in {"rax","eax","ax","al","ah"}
                                      for r in i.regs_access()[1]):
            zero = i.bytes == b"\x31\xc0"
        if pc == 0x4598f4b:
            assert i.mnemonic == "call" and pc+i.size == px+977
            continue
        todo.append((pc+i.size, zero))
    assert exits == {0x4598e14}
    print("reachable instructions", len({p for p,_ in seen}), "/", len(ins), "ret 4598e14 RAX=0")


destinations(body)
overflow(body)
returns(body)
for i in decode(body, px):
    show(i)
for va, patch, check in [(0x4598b95, b"\xfe", overflow),
                         (0x4598e04, b"\x90\x90", returns),
                         (0x4598b98, struct.pack("<i", 0x4598e06-0x4598b9c), returns),
                         (0x4598c9c, struct.pack("<i", reserve-0x4598ca0), destinations),
                         (0x4598f47, struct.pack("<i", 0x6493848-0x4598f4b), destinations)]:
    changed = bytearray(body)
    changed[va-px:va-px+len(patch)] = patch
    try:
        check(bytes(changed))
    except AssertionError:
        print("rejected", hex(va), patch.hex())
    else:
        raise RuntimeError("missed mutation")
