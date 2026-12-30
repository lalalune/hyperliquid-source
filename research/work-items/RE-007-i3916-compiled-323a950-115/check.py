# SPDX-License-Identifier: MIT
"""Static RE-007 #3916. Arguments: repo root, Linux layout.o, baseline|new."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("requires assertions")
root, obj, mode = sys.argv[1:]
work = Path(root) / "research/work-items"
base = 0x323a950
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(data):
    code = {i.address: i for i in decoder.disasm(data, 0)}
    assert sum(i.size for i in code.values()) == len(data)
    return code


with (Path(root) / "artifacts/node/115/hl-node").open("rb") as f:
    digest = hashlib.file_digest(f, "sha256").hexdigest()
    assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("node115", digest, "capstone", cs.__version__)

    def read(off, count):
        f.seek(off)
        return f.read(count)

    pc, length = struct.unpack("<iI", read(0x11d8c64, 8))
    assert (0x11d8c64 + pc, length) == (base, 9698)
    target = read(base - 0x1000, length)
    helper = read(0x3032e70 - 0x1000, 155)

log = (work / "RE-007-risk-reference-oracle-guard-drop/offline.log").read_text(encoding="utf-8")
old, = [bytes.fromhex(l.split()[2]) for l in log.splitlines() if l.startswith("reader source ")]
other = (work / "RE-007-risk-reference-oracle-messagepack/decoder.bin").read_bytes()
assert sha(old) == "28d19d314a515d445c8f7d6b66b6e3838297025c83529b9ac96b0fb10b3ff712"
assert sha(other) == "1b2302ed8b58f13ef89d9fa6e4b27765454b4ce7e05b727bbc6c47bce3b470bc"
assert mode in ("baseline", "new")
inputs = {"baseline": old, "new": other, "target": target}


def restores(code, small):
    # Exhaustive by final byte store. Check all six operands and register aliases.
    end = 0x71 if small else 0x81
    word, lo = (8, 6) if small else (16, 7)
    word_str = str(word) if small else hex(word)
    ins = list(code.values())
    out = {}
    for j, i in enumerate(ins):
        if i.mnemonic != "mov" or not i.op_str.startswith(f"byte ptr [rsp + {end:#x}],"):
            continue
        group = ins[j-5:j+1]
        reg = group[0].op_str.split(",")[0]
        wide, low = {"rax": ("eax", "al"), "rcx": ("ecx", "cl"),
                     "rdx": ("edx", "dl"), "rsi": ("esi", "sil")}[reg]
        assert [k.mnemonic for k in group] == ["mov", "mov", "movzx", "mov", "movzx", "mov"]
        assert [k.op_str for k in group] == [
            f"{reg}, qword ptr [rsp + {word_str}]",
            f"qword ptr [rsp + {end-9:#x}], {reg}",
            f"{wide}, byte ptr [rsp + {lo}]",
            f"byte ptr [rsp + {end-1:#x}], {low}",
            f"{wide}, byte ptr [rsp + {lo+1}]",
            f"byte ptr [rsp + {end:#x}], {low}"]
        out[group[0].address] = b"".join(k.bytes for k in group)
    return out


# Trace byte origins across selected copy slices. These are local transfer
# equations with live-ins, not an emulation of the intervening control flow.
def trace(name, code, report=True):
    src, dst, ranges = {
        "baseline": (0x100, 0x320, [(0xa83, 0xb05), (0x19f3, 0x1a1e),
                                  (0x1b25, 0x1b55), (0x1b9d, 0x1bbd)]),
        "target": (0x110, 0x330, [(0xa88, 0xb11), (0x1a3d, 0x1a68),
                                 (0x1b21, 0x1b2c), (0x1c53, 0x1c83), (0x1ccb, 0x1ce3)]),
        "new": (0x130, 0x330, [(0xaa4, 0xb2d), (0x1ab2, 0x1add),
                              (0x1b97, 0x1ba2), (0x1bef, 0x1c1f), (0x1c67, 0x1c7f)])
    }[name]
    mem = {src+i: i for i in range(56)}
    regs, ptr = {}, {"rsp": 0}
    aliases = {"edi": "dil", "ecx": "cl", "edx": "dl", "r8d": "r8b",
               "r12d": "r12b", "r13d": "r13b"}

    def addr(op):
        assert op.type == X86_OP_MEM and not op.mem.index
        return ptr[i.reg_name(op.mem.base)] + op.mem.disp

    def key(op):
        assert op.type == X86_OP_REG
        r = i.reg_name(op.reg)
        return aliases.get(r, r)

    for start, stop in ranges:
        pos = start
        while pos < stop:
            i = code[pos]
            pos += i.size
            if i.mnemonic in ("cmp", "je", "movabs"):
                continue
            a, b = i.operands
            if i.mnemonic == "lea":
                ptr[key(a)] = addr(b)
                continue
            assert i.mnemonic in ("mov", "movzx", "movups", "movaps")
            data = ([mem[addr(b)+n] for n in range(b.size)] if b.type == X86_OP_MEM
                    else regs[key(b)][:b.size])
            if a.type == X86_OP_REG:
                regs[key(a)] = data
            else:
                assert len(data) == a.size
                mem.update({addr(a)+n: x for n, x in enumerate(data)})
        assert pos == stop
        if report:
            print("copy", hex(start), inputs[name][start:stop].hex())
    assert [mem.get(dst+n) for n in range(56)] == list(range(56))
    small = name == "baseline"
    slot, lo, word = (0x68, 6, 8) if small else (0x78, 7, 16)
    partial = [*range(word, word+8), lo, lo+1, *range(slot+10, slot+56)]
    assert [mem.get(k) for k in partial] == list(range(56))
    if report:
        print("origins 56/56 partial", hex(slot), "success", hex(dst))


groups = {}
for name in (mode, "target"):
    raw = inputs[name]
    code = decode(raw)
    print(name, len(raw), sha(raw), "frame", code[10].op_str)
    assert code[10].mnemonic == "sub"
    assert code[10].op_str == ("rsp, 0x418" if name == "baseline" else "rsp, 0x428")
    trace(name, code)
    groups[name] = restores(code, name == "baseline")
    assert len(groups[name]) == (25 if name == "new" else 24)
    for off, block in groups[name].items():
        print("restore", hex(off), block.hex())

if mode == "new":
    print("extra source only", hex(0x24ee), groups[mode].pop(0x24ee).hex())
left, right = list(groups[mode].values()), list(groups["target"].values())
print("restore totals", sum(map(len, left)), sum(map(len, right)),
      "exact groups", sum(a == b for a, b in zip(left, right, strict=True)))
if mode == "baseline":
    assert all(len(b)-len(a) == 6 for a, b in zip(left, right))
    sys.exit()
assert left == right
assert sum(map(len, right)) == 818
assert target[0x173:0x18b] == other[0x172:0x18a]
assert target[0x1b21:0x1b2c] == other[0x1b97:0x1ba2]
assert target[0x1ccb:0x1ce3] == other[0x1c67:0x1c7f]
print("split seed", target[0x173:0x18b].hex(), "success reloads and stores equal")


def check(code, off, expected):
    i = code[off]
    assert i.mnemonic + " " + i.op_str == expected, (hex(off), i.op_str)
    print(hex(off), i.bytes.hex(), expected)


def direct(code, off, va, destination):
    i = code[off]
    assert i.mnemonic == "call" and i.bytes[0] == 0xe8
    assert va + off + 5 + struct.unpack("<i", i.bytes[1:])[0] == destination
    print(hex(va+off), i.bytes.hex(), "call", hex(destination))


check(code, 0xa76, "lea rdi, [rsp + 0x110]")
direct(code, 0xa83, base, 0x3319ce0)
check(code, 0x1686, "jne 0x1a3d")
check(code, 0x1b2c, "jne 0x1c0c")
check(code, 0x1d04, "jne 0x11a1")
check(code, 0x11a8, "lea rsi, [rsp + 0x2f0]")
check(code, 0x11b0, "mov edx, 0x98")
check(code, 0x257e, "lea rdi, [rsp + 0x78]")
direct(code, 0x2583, base, 0x3032e70)
drop = decode(helper)
check(drop, 0, "mov rax, qword ptr [rdi]")
check(drop, 9, "jno 0x50")
check(drop, 0x12, "mov rcx, qword ptr [rdi + 8]")
check(drop, 0x52, "mov rdi, qword ptr [rdi + 8]")
check(drop, 0x56, "imul rsi, rax, 0x38")
check(drop, 0x5a, "xor edx, edx")
check(drop, 0x5c, "jmp qword ptr [rip + 0x34ac5ce]")
assert 0x3032e70 + 0x62 + drop[0x5c].disp == 0x64df4a0
direct(drop, 0x86, 0x3032e70, 0x3910260)

with open(obj, "rb") as f:
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64"
    layout = struct.unpack("<7Q", elf.get_section_by_name(".rodata.LAYOUT").data())
    print("size, stride, kto, d, m, k, c", layout)
    assert layout == (56, 56, 0, 32, 48, 49, 50)
    discard = elf.get_section_by_name(".text.discard").data()
    print("discard", discard.hex())
    probe = decode(discard)
    check(probe, 0xe, "movabs r12, 0x8000000000000001")
    check(probe, 0x32, "mov rdi, qword ptr [rbx + 8]")
    check(probe, 0x36, "imul rsi, rax, 0x38")
    check(probe, 0x3a, "mov edx, 8")
    check(probe, 0x4a, "mov rcx, qword ptr [rbx + 8]")
    rel = elf.get_section_by_name(".rela.text.discard")
    ref, = [r for r in rel.iter_relocations() if r["r_offset"] == 0x41]
    assert ref["r_info_type"] == 9 and ref["r_addend"] == -4
    sym = elf.get_section(rel["sh_link"]).get_symbol(ref["r_info_sym"]).name
    assert "rust_dealloc" in sym
    print("discard +0x41 GOTPCREL", sym, "-4")

for label, positions in [("swap success", [0x1b25, 0x1b2b]),
                         ("lose high byte", [0xaff+4]), ("shift restore", [0x253c+4])]:
    bad = bytearray(target)
    for p in positions:
        bad[p] ^= 1
    altered = decode(bad)
    try:
        if label == "shift restore":
            restores(altered, False)
        else:
            trace("target", altered, False)
    except AssertionError:
        print("rejected", label, *map(hex, positions))
    else:
        raise AssertionError(label)
