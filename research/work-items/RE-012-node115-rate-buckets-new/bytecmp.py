"""Byte comparison of the rebuilt constructor with #115 0x4784130..0x4784747.

Usage, from the repository root: python3 bytecmp.py BUILT_BINARY
Instructions are decoded with capstone and paired in order. Only relocation
fields are masked: the disp32 of RIP-relative operands and the rel32/rel8 of
direct calls and jumps. Every other byte (opcodes, registers, stack offsets,
immediates) must be equal for a pair to count as equal.
"""
import hashlib, subprocess, sys
import capstone
from capstone import x86

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LO, HI = 0x4784130, 0x4784747
SYMBOL = "RateBuckets2ip"


def body(path, lo, hi):
    out = subprocess.run(["readelf", "-SW", path], capture_output=True, text=True, check=True).stdout
    data = open(path, "rb").read()
    for line in out.splitlines():
        f = line.replace("[ ", "[").split()
        if len(f) > 6 and f[1] == ".text":
            addr, off = int(f[3], 16), int(f[4], 16)
            return data[off + lo - addr: off + hi - addr]
    raise SystemExit("no .text")


def masked(code, base):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    rows = []
    for ins in md.disasm(code, base):
        b = bytearray(ins.bytes)
        if ins.disp_offset and any(op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP
                                   for op in ins.operands):
            b[ins.disp_offset:ins.disp_offset + ins.disp_size] = b"\0" * ins.disp_size
        if ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL):
            if ins.operands and ins.operands[0].type == x86.X86_OP_IMM:
                n = ins.imm_size
                b[len(b) - n:] = b"\0" * n
        rows.append((ins.address - base, bytes(b), ins.mnemonic + " " + ins.op_str))
    return rows


def main():
    built = sys.argv[1]
    assert hashlib.sha256(open(NODE, "rb").read()).hexdigest() == SHA, "wrong target"
    syms = subprocess.run(["nm", "-S", built], capture_output=True, text=True, check=True).stdout
    (addr, size), = [(int(a, 16), int(s, 16)) for a, s, _, n in
                     (l.split() for l in syms.splitlines() if len(l.split()) == 4) if SYMBOL in n]
    mine, target = masked(body(built, addr, addr + size), addr), masked(body(NODE, LO, HI), LO)
    print("rebuilt %d bytes %d instructions; target %d bytes %d instructions"
          % (size, len(mine), HI - LO, len(target)))
    equal = sum(1 for m, t in zip(mine, target) if m[1] == t[1])
    eqbytes = sum(len(t[1]) for m, t in zip(mine, target) if m[1] == t[1])
    print("pairwise equal instructions outside relocation fields: %d of %d (%d of %d bytes)"
          % (equal, len(target), eqbytes, HI - LO))
    for m, t in zip(mine, target):
        if m[1] != t[1]:
            print("+%#05x rebuilt %-44s | #115 %s" % (t[0], m[2], t[2]))


main()
