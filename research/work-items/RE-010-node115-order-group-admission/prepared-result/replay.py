"""Static byte provenance only. Compile and run independently authored Rust."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

assert __debug__
target = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(target).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-006 #115", digest, "capstone", cs.__version__)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
ins = {}


def window(start, end):
    # .text VA - file offset = 0x1000, see readelf -SW
    data = target[start-4096:end-4096]
    for i in decoder.disasm(data, start):
        assert i.address == start
        ins[start] = i
        print(hex(start), i.bytes.hex(), i.mnemonic, i.op_str)
        start += i.size
    assert start == end


for bounds in [(0x5565181, 0x55651c0), (0x59316ff, 0x5931791),
               (0x59319c3, 0x5931b38), (0x5931c4c, 0x5931c55),
               (0x5931df2, 0x5931ec7), (0x5931fc4, 0x593209d),
               (0x5932220, 0x593222c), (0x59322f1, 0x5932327)]:
    window(*bounds)

table = target[0x93700c:0x93701c]
print("dispatch", table.hex())
assert [0x93700c + x for x in struct.unpack("<4i", table)] == [
    0x5931acd, 0x593212c, 0x5932147, 0x5931acd]
assert ins[0x5565181].operands[0].imm == 0x59316a0
for va, op, imm in [
    (0x5931a76, "cmp", 100000001), (0x5931a85, "jne", 0x5931b2f),
    (0x5931b2f, "mov", 0xb6), (0x5931a8e, "je", 0x5931c4c),
    (0x5931c4c, "mov", 0x6e), (0x5931a9f, "jno", 0x5931c55),
    (0x5931dfa, "cmp", 100), (0x5931dfe, "jbe", 0x5931e09),
    (0x5931e00, "mov", 0x13a), (0x5931e42, "call", 0x59352a0),
    (0x5931e68, "call", 0x4ef43a0), (0x5931e6d, "mov", 0x139),
    (0x5931e7d, "je", 0x5931ea5), (0x5931e8e, "call", 0x4dc0460),
    (0x5931e9f, "ja", 0x5931b33), (0x593201c, "call", 0x5b8b260),
    (0x5932056, "call", 0x556df00), (0x593208e, "jbe", 0x59322f1),
    (0x5932094, "mov", 0xb8)]:
    assert ins[va].mnemonic == op and ins[va].operands[-1].imm == imm


def provenance():
    # Distinct labels for every source byte, including output canaries.
    mem = {"rsp": [None]*584, "rbx": list(range(40, 88)),
           "r15": list(range(112, 224))}
    regs = {}
    for disp, src, size in [(0xd0, 88, 24), (0xc0, 24, 8),
                            (0xb0, 32, 8), (0xe8, 80, 8)]:
        mem["rsp"][disp:disp+size] = range(src, src+size)
    for va, i in ins.items():
        if not (0x59319e8 <= va < 0x5931a6f or 0x5931acd <= va < 0x5931b2a):
            continue
        if va == 0x5931ad5:  # restore result base
            continue
        assert i.mnemonic in ("mov", "movaps", "movups", "movdqa", "movdqu")
        dst, src = i.operands
        assert dst.size == src.size
        if src.type == X86_OP_MEM:
            assert not src.mem.index
            off = src.mem.disp
            labels = mem[i.reg_name(src.mem.base)][off:off+src.size]
        elif src.type == X86_OP_IMM:
            labels = [-1-b for b in src.imm.to_bytes(src.size, "little")]
        else:
            assert src.type == X86_OP_REG
            labels = regs[src.reg]
        assert len(labels) == dst.size and None not in labels
        if dst.type == X86_OP_REG:
            regs[dst.reg] = labels
        else:
            assert dst.type == X86_OP_MEM and not dst.mem.index
            off = dst.mem.disp
            mem[i.reg_name(dst.mem.base)][off:off+dst.size] = labels
    return mem["r15"]


labels = provenance()
print("input 0..87, prepared 88..111, original output 112..223, constants -1-byte", labels)
crate = Path("src/node115-order-group-admission")
with tempfile.TemporaryDirectory() as tmp:
    lib = tmp + "/libadmission.rlib"
    exe = tmp + "/check"
    subprocess.run(["rustc", "--edition=2021", "-O", "--crate-name=admission",
                    "--crate-type=rlib", str(crate/"src/lib.rs"), "-o", lib], check=True)
    subprocess.run(["rustc", "--edition=2021", "-O", "--extern", "admission="+lib,
                    str(Path(__file__).with_name("image.rs")), "-o", exe], check=True)
    data = subprocess.check_output([exe])
    assert len(data) == 32*336
    for start in range(0, len(data), 336):
        sources = data[start:start+224]
        actual = data[start+224:start+336]
        expected = bytes(sources[x] if x >= 0 else -1-x for x in labels)
        assert actual == expected
        for idx in range(112):
            changed = bytearray(actual)
            changed[idx] ^= 1
            assert changed != expected
print("success images 32/32, individual byte corruptions rejected 3584/3584")
