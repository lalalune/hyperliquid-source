"""Static branch evaluator for the #115 missing-rate exclusion path."""
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_IMM

w = Path("work/i3919/descent")
elf = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(elf).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("Capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
base = 0x2bdfc87
raw = elf[base-4096:0x2bdfda9-4096]
compiled = (w / "a.bin").read_bytes()
for addr, data in [(base, raw), (0xa6, compiled[0xa6:0x100])]:
    for i in md.disasm(data, addr):
        print(hex(i.address), i.bytes.hex(), f"{i.mnemonic} {i.op_str}".rstrip())
    assert i.address + i.size == addr + len(data)
t = raw[0x2bdfd30-base:0x2bdfd55-base]
s = compiled[0xc0:0xe5]
diff = [i for i, (x, y) in enumerate(zip(t, s)) if x != y]
print("scan", t.hex(), s.hex(), "different offsets", diff)
assert len(t) == len(s) == 37 and diff == [4, 5, 7, 8, 18, 20]
assert raw[0x2bdfcee-base:0x2bdfcf8-base].hex() == "660f57c0f20f11442430"

# Synthetic full fanout nodes. In-order keys include gaps at both extremes.
def fixture(height):
    mem = {0x4c8: 0, 0x4d0: height}
    keys = []
    def node(level):
        ptr = 0x1000 + 256 * len(mem)
        mem[ptr+0x62] = 11
        for edge in range(12):
            if level:
                mem[ptr+0x68+edge*8] = node(level-1)
            if edge < 11:
                keys.append(3*len(keys)+2)
                mem[ptr+8+edge*8] = keys[-1]
        return ptr
    if height >= 0:
        mem[0x4c8] = node(height)
    return mem, keys

# Decode operands once. 32-bit writes zero-extend. Only CF and ZF are live
# across these branch sites. INC does not feed a conditional here.
def decode(data):
    code = {}
    for i in md.disasm(data, base):
        if not 0x2bdfcf8 <= i.address < 0x2bdfd80:
            continue
        args = []
        for op in i.operands:
            def reg(r):
                name = i.reg_name(r)
                return {"edi":"rdi", "esi":"rsi"}.get(name, name)
            if op.type == X86_OP_REG:
                args.append(reg(op.reg))
            elif op.type == X86_OP_IMM:
                args.append(op.imm)
            else:
                m = op.mem
                args.append((reg(m.base), reg(m.index), m.scale, m.disp))
        code[i.address] = i.mnemonic, i.address+i.size, args, (1 << (8*i.operands[0].size))-1
    return code

def append(code, mem, key):
    r = {"rbx":key, "r15":0, None:0}
    pc = 0x2bdfcf8
    for _ in range(500):
        if pc in (0x2bdfca0, 0x2bdfd80):
            return int(pc == 0x2bdfd80)
        op, pc, args, mask = code[pc]
        if op.endswith("nop"):
            continue
        a = args[0]
        if op.startswith("j"):
            if {"ja":not cf and not zf, "jae":not cf, "jb":cf,
                "je":zf, "jmp":True}[op]:
                pc = a
            continue
        if op in ("seta", "setae"):
            r[a] = int(not cf and (op == "setae" or not zf))
            continue
        if op == "inc":
            r[a] = (r[a]+1) & mask
            continue
        b = args[1]
        if isinstance(b, tuple):
            x, y, scale, disp = b
            b = mem[(r[x]+r[y]*scale+disp) % (1 << 64)]
        elif isinstance(b, str):
            b = r[b]
        if op in ("mov", "movzx"):
            r[a] = b & mask
        elif op in ("cmp", "sub", "test"):
            cf, zf = r[a] < b, r[a] == b
            if op == "test":
                cf, zf = False, (r[a] & b) == 0
            if op == "sub":
                r[a] = (r[a]-b) & mask
        elif op == "shl":
            r[a] = (r[a] << b) & mask
        elif op == "add":
            r[a] = (r[a]+b) & mask
            zf = r[a] == 0
        elif op == "sbb":
            r[a] = (r[a]-b-cf) & mask
        else:
            raise ValueError(op)
    raise ValueError("loop bound")

fixtures = [fixture(h) for h in (-1, 0, 1, 2)]
lines = "".join(" ".join(map(str, keys))+"\n" for _, keys in fixtures)
outputs = check_output([w/"check"], input=lines.encode()).splitlines()
queries = [*range(10002), 2**64-1]
code = decode(raw)
assert len(outputs) == len(fixtures)
for (mem, keys), result in zip(fixtures, outputs):
    expected = bytes(48+append(code, mem, k) for k in queries)
    assert expected == result
    print(len(keys), len(result), result.count(b"1"), sha256(result).hexdigest())
for address, replacement, key in [(0x2bdfcff, 0x73, 9999), (0x2bdfd3c, 0x93, 2),
                                  (0x2bdfd5f, 0x72, 2), (0x2bdfd7d, 0x70, 2)]:
    changed = bytearray(raw)
    changed[address-base] = replacement
    observed = append(decode(changed), mem, key)
    print("mutation", hex(address), hex(replacement), key, observed)
    assert observed != result[key]-48
