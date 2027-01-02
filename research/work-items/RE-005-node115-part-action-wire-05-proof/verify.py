"""Run from repository root. Static reads only, including the mutation controls."""
import csv
import hashlib
import platform
import struct
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "Python", platform.python_version(), "capstone", cs.__version__,
      "pyelftools", elftools.__version__)
elf = ELFFile(target.open("rb"))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(section, va, size):
    s = elf.get_section_by_name(section)
    offset = va - s["sh_addr"]
    assert 0 <= offset <= s["sh_size"] - size
    elf.stream.seek(s["sh_offset"] + offset)
    data = elf.stream.read(size)
    assert len(data) == size
    return data


def rows(path):
    with open(path) as stream:
        yield from csv.DictReader(stream, delimiter="\t")


# Name matcher entries, identifier decoder, numeric dispatcher, unsigned visitor.
groups = [
    ("PERP", 0x2ba4e30, 0x2ba5c90, 0x195c140, 0x3408270, 0x444fd10),
    ("SHORT114", 0x287dcb0, 0x287ec80, 0x1bfca70, 0x3408ab0, 0x4690720),
    ("TAG18", 0x286cc60, 0x286cef0, 0x1c2d2c0, 0x3486dd0, 0x4683380),
]
starts = {a for group in groups for a in group[1:]}
index = {int(r["start_va"], 16): r for r in rows("work/index/node-115-fde.tsv")
         if int(r["start_va"], 16) in starts}
relocs = {slot: addend for slot, info, addend in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data()) if info == 8}
names = list(rows("research/work-items/RE-010-enum-variant-matchers-115/names.tsv"))


def body(start):
    row = index[start]
    fde = int(row["fde_va"], 16)
    length, back, delta, size = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    assert length >= 12 and fde + 4 - back == int(row["cie_va"], 16)
    assert fde + 8 + delta == start and start + size == int(row["end_va"], 16)
    code = {i.address: i for i in md.disasm(read(".text", start, size), start)}
    assert sum(i.size for i in code.values()) == size
    print(f"FDE {fde:#x} [{start:#x},{start+size:#x}) {len(code)} insns")
    return code


def show(i):
    print(f" {i.address:x} {i.bytes.hex():16} {i.mnemonic} {i.op_str}")


def direct(code, dest):
    hits = [i for i in code.values() if i.mnemonic == "call" and
            i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm == dest]
    for i in hits:
        show(i)
    return hits


def rip(i):
    assert i.reg_name(i.operands[-1].mem.base) == "rip"
    return i.address + i.size + i.disp


def resolve(table, data, code):
    result = []
    for delta, in struct.iter_unpack("<i", data):
        arm = code[table + delta]
        assert arm.mnemonic == "mov" and arm.op_str.startswith("word ptr [rax], ")
        assert code[arm.address + arm.size].mnemonic == "ret"
        result.append(arm.operands[1].imm)
    return result


def compare(words, records):
    if not records:
        raise ValueError("compare requires at least one record")
    for r in records:
        if words[int(r["variant"])] != int(r["result_word"], 16):
            raise ValueError(f"numeric/name mismatch at {r['wire_name']}")


for label, byte_va, str_va, dec, dispatch, visitor in groups:
    print(label)
    byte_code, str_code, decoder, number, unsigned = map(
        body, (byte_va, str_va, dec, dispatch, visitor))
    assert len(direct(decoder, byte_va)) == 2
    assert len(direct(decoder, str_va)) == 1
    call = decoder[dec + 162]
    assert call.mnemonic == "call"
    show(call)
    slot = rip(call)
    assert relocs[slot] == dispatch
    print(f" R_X86_64_RELATIVE {slot:#x} -> {dispatch:#x}")
    assert len(direct(number, visitor)) == 2
    head = list(unsigned.values())[:7]
    for i in head:
        show(i)
    assert [i.mnemonic for i in head] == ["mov", "cmp", "ja", "lea", "movsxd", "add", "jmp"]
    assert head[0].op_str == "rax, rdi" and head[1].op_str.startswith("rsi, ")
    assert head[3].op_str.startswith("rcx, ")
    assert [i.op_str for i in head[4:]] == ["rdx, dword ptr [rcx + rsi*4]", "rdx, rcx", "rdx"]
    n = head[1].operands[1].imm + 1
    error = head[2].operands[0].imm
    assert unsigned[error].mnemonic == "push"
    assert error < direct(unsigned, 0x3046740)[0].address
    table = rip(head[3])
    raw = read(".rodata", table, n * 4)
    words = resolve(table, raw, unsigned)
    assert words == [9 + (k << 8) for k in range(n)]
    records = [r for r in names if r["enum"] == label]
    assert {int(r["variant"]) for r in records} == set(range(n))
    compare(words, records)
    for r in records:
        word = words[int(r["variant"])]
        assert int(r["result_word"], 16) == word
        for col, code in (("bytes_store_va", byte_code), ("str_store_va", str_code)):
            store = code[int(r[col], 16)]
            assert store.mnemonic == "mov" and store.op_str.startswith("word ptr [")
            assert store.operands[1].type == cs.CS_OP_IMM and store.operands[1].imm == word
            if r["wire_name"] in ("setFeeScale", "setDeployerFees"):
                print(r["wire_name"])
                show(store)
    print(f" table={table:#x} n={n} names={len(records)} stores={2*len(records)}")
    # Redirect a real entry to another valid block, preserving bounds and all opcodes.
    bad = bytearray(raw)
    bad[36:40] = raw[40:44]
    changed = resolve(table, bad, unsigned)
    assert [j for j in range(n) if changed[j] != words[j]] == [9]
    try:
        compare(changed, records)
    except ValueError as exc:
        print(" caught", exc)
    else:
        raise AssertionError("corrupt table accepted")
    print(f" control @{table+36:#x} {raw[36:40].hex()}->{bad[36:40].hex()} "
          f"index 9 rejected {changed[9]:#06x} != {words[9]:#06x}")
