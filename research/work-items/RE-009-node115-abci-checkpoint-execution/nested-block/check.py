"""Trace selected nested field loads from the pinned apply FDE, offline."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import capstone as cs

node = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(node).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-009 #115", digest, "Capstone", cs.__version__)
delta, size = unpack_from("<iI", node, 0x13a0a74)
start = 0x13a0a74 + delta
assert (start, start + size) == (0x5a04e40, 0x5a065f8)
code = node[start - 0x1000:start - 0x1000 + size]
assert sha256(code).hexdigest() == "0b02c1aa991621342fe2b8142673bcc4df5b8f4bc7e692779b2802870b114388"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def inspect(body, verbose=False):
    loads = []
    edges = []
    for ins in md.disasm(body, start):
        if ins.address > 0x5a04fe9:
            break
        if verbose and (0x5a04e71 <= ins.address <= 0x5a04eab or
                        0x5a04eea <= ins.address <= 0x5a04f4c or ins.address >= 0x5a04fd6):
            print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str)
        if ins.address == 0x5a04e71:
            assert ins.op_str == "rax, qword ptr [rbx + 0x18]"
        if 0x5a04e71 < ins.address <= 0x5a04f29:
            if ins.mnemonic == "mov" and ins.operands[1].type == cs.CS_OP_MEM:
                dst, src = ins.operands
                if ins.reg_name(src.mem.base) == "rax":
                    assert not src.mem.index
                    loads.append((ins.reg_name(dst.reg), src.mem.disp, src.size))
        if 0x5a04eea <= ins.address <= 0x5a04f4c and ins.group(cs.CS_GRP_JUMP):
            edges.append((ins.mnemonic, ins.operands[0].imm))
        if ins.address == 0x5a04fe9:
            assert ins.mnemonic == "call" and ins.operands[0].imm == 0x5483850
    assert loads == [("rcx", 56, 8), ("ecx", 64, 4), ("r13", 24, 8),
                     ("rdi", 32, 8), ("rsi", 40, 8), ("rdx", 48, 8), ("r14", 16, 8)]
    assert edges == [("jbe", 0x5a0621d), ("jne", 0x5a0624a), ("jne", 0x5a0626d),
                     ("jne", 0x5a0626d), ("jne", 0x5a06290)]
    if verbose:
        print("nested register, offset, size", loads)
        print("minimum prefix", max(d + w for _, d, w in loads))


inspect(code, True)
for va in [0x5a04e8b, 0x5a04e96, 0x5a04ea6, 0x5a04eee, 0x5a04f2c]:
    bad = bytearray(code)
    bad[va - start] ^= 1
    try:
        inspect(bad)
    except AssertionError:
        print("rejected one-bit mutation", hex(va))
    else:
        raise ValueError(hex(va))
