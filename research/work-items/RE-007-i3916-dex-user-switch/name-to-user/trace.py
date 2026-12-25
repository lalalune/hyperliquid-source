"""Static #115 projection. Run from repository root."""
import io
import struct
import sys
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("requires assertions")
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest)
elf = ELFFile(io.BytesIO(data))
text = elf.get_section_by_name(".text")
fdes = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}
rel = {a: (t, b) for a, t, b in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data())}
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def body(a, n):
    assert fdes[a] == a+n
    pos = a-text["sh_addr"]
    assert 0 <= pos <= text["sh_size"]-n
    pos += text["sh_offset"]
    raw = data[pos:pos+n]
    print(hex(a), hex(a+n), sha256(raw).hexdigest())
    return raw


def check(a, raw, spec, slots, ranges, log):
    ins = {i.address-a: i for i in md.disasm(raw, a)}
    assert sum(i.size for i in ins.values()) == len(raw)
    for k, want in spec.items():
        i = ins[k]
        assert i.mnemonic+" "+i.op_str == want, (hex(k), i.mnemonic, i.op_str, want)
    for k, (slot, dest) in slots.items():
        i = ins[k]
        assert i.mnemonic == "call" and "[rip" in i.op_str
        assert i.address+i.size+i.disp == slot
        typ, target = rel[slot]
        if isinstance(dest, str):
            assert typ & 0xffffffff == 6
            assert elf.get_section_by_name(".dynsym").get_symbol(typ >> 32).name == dest
        else:
            assert typ == 8 and target == dest and target in fdes
        if log:
            print(hex(i.address), hex(slot), dest if isinstance(dest, str) else hex(dest))
    if log:
        for k, i in ins.items():
            if any(lo <= k < hi for lo, hi in ranges):
                print(hex(i.address), hex(k), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())


def trace(a, n, spec, slots, ranges, flips):
    raw = body(a, n)
    check(a, raw, spec, slots, ranges, True)
    for k in flips:
        bad = bytearray(raw)
        bad[k] ^= 1
        try:
            check(a, bad, spec, slots, ranges, False)
        except AssertionError:
            print("rejected", hex(a+k))
        else:
            raise ValueError(hex(a+k))


trace(0x446af70, 254, {
    0x14: "je 0x446afee", 0x2d: "imul r13, rax, 0x510",
    0x50: "cmp rbp, qword ptr [r12 + 0x378]", 0x58: "jo 0x446afb0",
    0x5a: "mov rax, qword ptr [r12 + 0x4a0]", 0x62: "cmp qword ptr [rax + 0x10], r14",
    0x7a: "jne 0x446afb0", 0x97: "mov qword ptr [rbx + 8], r12",
    0x9b: "mov cx, 0x1a2", 0xa1: "mov cx, 0x156",
}, {0x72: (0x64df9f8, "bcmp")}, [(0, 254)], [0x59, 0x5d, 0x74, 0xa3])
trace(0x446b3f0, 113, {
    5: "cmp rsi, qword ptr [rdi + 0x10]", 9: "jae 0x446b41d",
    11: "imul rbx, rsi, 0x510", 18: "add rbx, qword ptr [rdi + 8]",
    36: "mov rax, rbx",
}, {}, [(0, 113)], [10, 14])
for a, off in [(0x2c4d2f0, 0x7c0), (0x55b8420, 0x7c0), (0x55b93f0, 0x1330)]:
    trace(a, 4040, {
        0x21: f"cmp byte ptr [rsi + {off+0x3da:#x}], 3",
        0x32: "mov word ptr [r14 + 0x10], 0x91",
        0x6e: f"add rsi, {off:#x}", 0x84: "mov qword ptr [rsp + 0x90], rsi",
        0x97: "cmp eax, 0x1a2", 0xa7: "cmp qword ptr [rbx + 0x378], rbp",
        0xb8: "cmp qword ptr [rbx + 0x408], rax", 0xc5: "mov rsi, qword ptr [rbx + 0x50]",
        0x1f3: "mov word ptr [r14 + 0x10], 0x19e",
        0x42b: "mov qword ptr [rsp + 0x88], rsi", 0x47b: "mov rsi, qword ptr [rsp + 0x88]",
        0x573: "mov rdi, qword ptr [rsp + 0x90]", 0x591: "mov rsi, rax",
    }, {0x8c: (0x64e6a68, 0x446af70), 0x57b: (0x64e6ad8, 0x446b3f0),
        0x594: (0x64e7c98, 0x448cd50)},
        [(0, 0xd6), (0x14c, 0x1ae), (0x1f3, 0x299), (0x427, 0x5ac)],
        [0x27, 0x8e, 0xc8, 0x47f, 0x57d, 0x596])
