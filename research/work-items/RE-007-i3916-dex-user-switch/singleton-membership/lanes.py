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
from capstone.x86 import X86_OP_MEM, X86_OP_REG

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def decode(raw, va):
    seq = list(md.disasm(raw, va))
    assert sum(i.size for i in seq) == len(raw)
    return seq


def show(i):
    print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())


# Symbolic byte origins before PCMPEQB, then sets of equality requirements
# per output mask bit. None is the zero extension of a MOVD load.
def lanes(raw, va, bases, log):
    regs = {}
    code = decode(raw, va)
    if log:
        for i in code:
            show(i)
    assert [(i.mnemonic, i.op_str) for i in code[-2:]] == [
        ("cmp", "eax, 0xffff"), ("sete", "al")]
    assert code[-3].mnemonic == "pmovmskb" and code[-3].op_str.startswith("eax, ")
    for i in code[:-3]:
        dst, src = i.operands
        assert dst.type == X86_OP_REG and dst.size == 16
        if src.type == X86_OP_MEM:
            assert not src.mem.index
            label, start = bases[src.mem.base]
            offset = src.mem.disp-start
            assert 0 <= offset <= 20-src.size
            rhs = [(label, offset+j) for j in range(src.size)] + [None]*(16-src.size)
        else:
            assert src.type == X86_OP_REG
            rhs = regs[src.reg]
        if i.mnemonic in ("movd", "movdqu"):
            assert src.size == (4 if i.mnemonic == "movd" else 16)
            regs[dst.reg] = rhs
        elif i.mnemonic == "pcmpeqb":
            out = []
            for x, y in zip(regs[dst.reg], rhs):
                if x is None and y is None:
                    out.append(set())
                else:
                    assert x and y and x[0] != y[0] and x[1] == y[1]
                    out.append({x[1]})
            regs[dst.reg] = out
        else:
            assert i.mnemonic == "pand"
            regs[dst.reg] = [x | y for x, y in zip(regs[dst.reg], rhs)]
    result = regs[code[-3].operands[1].reg]
    assert result == [{j, j+16} if j < 4 else {j} for j in range(16)]
    if log:
        print("mask bit requirements", *map(sorted, result))
    return result


def prove(raw, va, bases, positions):
    result = lanes(raw, va, bases, True)
    for pos in positions:
        damaged = bytearray(raw)
        damaged[pos] ^= 1
        try:
            lanes(damaged, va, bases, False)
        except AssertionError:
            print("rejected", hex(va+pos))
        else:
            raise ValueError(pos)
    return result


from capstone.x86 import X86_REG_RAX, X86_REG_RSP, X86_REG_RDI, X86_REG_RSI

obj = Path("work/i3920/m1.o").read_bytes()
print("object", sha256(obj).hexdigest())
rust = ELFFile(io.BytesIO(obj))
sym, = rust.get_section_by_name(".symtab").get_symbol_by_name("singleton_matches")
raw = rust.get_section(sym["st_shndx"]).data()
assert sym["st_value"] == 0 and len(raw) == sym["st_size"] == 50
assert raw[-1] == 0xc3
expected = prove(raw[:-1], 0, {X86_REG_RDI: ("entry", 128), X86_REG_RSI: ("user", 0)},
                 (4, 20, 28, 42))
show(decode(raw, 0)[-1])
for a in (0x2c4d2f0, 0x55b8420, 0x55b93f0):
    assert fdes[a] == a+4040
    pos = text["sh_offset"]+a-text["sh_addr"]
    body = data[pos:pos+4040]
    print(hex(a), sha256(body).hexdigest())
    code = {i.address-a: i for i in decode(body, a)}
    for k, want in {
        0x243: "mov r13, qword ptr [rbx + 0x70]", 0x247: "test r13, r13",
        0x24a: f"je {a+0x427:#x}", 0x250: "cmp r13, 1", 0x254: f"jne {a+0x42b:#x}",
        0x25a: "mov rax, qword ptr [rbx + 0x68]", 0x294: f"jmp {a+0x487:#x}",
        0x427: "xor eax, eax", 0x429: f"jmp {a+0x487:#x}",
        0x4d5: "mov byte ptr [rsp + 0x1a8], al", 0x503: f"jne {a+0x5fd:#x}",
        0x5fd: "test al, al", 0x5ff: f"je {a+0x700:#x}",
    }.items():
        i = code[k]
        show(i)
        assert i.mnemonic+" "+i.op_str == want
    observed = prove(body[0x25e:0x294], a+0x25e,
                     {X86_REG_RAX: ("entry", 128), X86_REG_RSP: ("user", 0x150)},
                     (4, 13, 21, 34, 47))
    assert observed == expected
