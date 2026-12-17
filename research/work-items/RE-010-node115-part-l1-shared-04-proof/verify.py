"""Static data flow on two iterator setup paths. Run from repository root."""
import hashlib
import struct
import subprocess as sp
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
sha = lambda b: hashlib.sha256(b).hexdigest()
digest = sha(node.read_bytes())
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, sys.version.split()[0], cs.__version__)
for cmd in (["readelf", "--version"], ["rustc", "+1.95.0", "-V"]):
    print(sp.check_output(cmd, text=True).splitlines()[0])
for path in (here/"probe.rs", Path("src/node115-slice20-equal/identifier_check.rs")):
    print(path.name, sha(path.read_bytes()))

start, stop = 0x5373ab0, 0x5373e34
caller = 0x5378220
frames = [(start, stop), (caller, 0x537aa59)]
with node.open("rb") as f:
    section = ELFFile(f).get_section_by_name(".text")
    bias = section["sh_addr"] - section["sh_offset"]
    blobs = {}
    for a, b in frames:
        assert section["sh_addr"] <= a < b <= section["sh_addr"] + section["sh_size"]
        f.seek(a - bias)
        blobs[a] = f.read(b - a)
with sp.Popen(["readelf", "-wf", node], stdout=sp.PIPE) as proc:
    hits = [line.decode().strip() for line in proc.stdout
            if b" FDE " in line and (b"pc=0000000005373ab0" in line or b"pc=0000000005378220" in line)]
    assert proc.wait() == 0
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(a, data):
    ins = {i.address: i for i in md.disasm(data, a)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


for a, b in frames:
    line, = [v for v in hits if f"pc={a:016x}..{b:016x}" in v]
    print(line, hex(a - bias), sha(blobs[a]))
outer = decode(caller, blobs[caller])
refs = [i.address for i in outer.values() if i.mnemonic == "call" and i.op_str == hex(start)]
assert refs == [0x5378a81, 0x5378b1a]
for addr in (0x5378a52, 0x5378a66, refs[0], 0x5378abd, 0x5378af2, 0x5378aff, refs[1]):
    show(outer[addr])
code = decode(start, blobs[start])
edges = 0
for i in code.values():
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in code
        edges += 1
    if i.mnemonic not in ("ret", "jmp", "ud2") and i.address + i.size != stop:
        assert i.address + i.size in code
    if (start <= i.address <= 0x5373b8b or 0x5373c7b <= i.address <= 0x5373d92
            or i.mnemonic in ("ret", "ud2")):
        show(i)
assert code[0x5373e2f].op_str == "0x63f0a50"
print("decoded", len(code), "direct jumps", edges)


# Begin with saved pair address R14. Collapse collection/evaluation to
# externally supplied results, preserving the saved register across calls.
mask = (1 << 64) - 1
aliases = dict(eax="rax", ebx="rbx", bl="rbx", ecx="rcx", cl="rcx", edx="rdx",
               dl="rdx", edi="rdi", dil="rdi", esi="rsi", r8d="r8")


def trace(ins, row):
    r = dict(r14=1024, rdi=1024, rsp=2048)
    mem = dict(zip(range(1024, 1088, 8), struct.unpack("<8Q", row[:64])))
    pc = 0x5373acd
    out = bytearray()

    def name(reg):
        n = i.reg_name(reg)
        return aliases.get(n, n)

    def addr(o):
        m = o.mem
        return (r[name(m.base)] + m.disp + (r[name(m.index)] * m.scale if m.index else 0)) & mask

    def val(o):
        if o.type == cs.CS_OP_IMM:
            return o.imm & mask
        if o.type == cs.CS_OP_MEM:
            return mem[addr(o)]
        return r[name(o.reg)] & ((1 << (8 * o.size)) - 1)

    for _ in range(150):
        if pc == 0x5373d94:
            return bytes(out) + bytes([r["rax"] & 255])
        i = ins[pc]
        pc += i.size
        op = i.mnemonic
        a, *rest = i.operands
        if op == "call":
            if i.address in (0x5373b8b, 0x5373d72):
                assert r["rsi"] == 2056 and r["rdi"] == 2128
                w = [mem[r["rsi"] + k * 8] for k in range(9)]
                if w[0] != 2:
                    w[4] = w[8]  # Tree count, not the presence flag.
                out.extend(struct.pack("<5Q", *w[:5]))
                if i.address == 0x5373b8b:
                    pc = 0x5373c8d
                    r["rax"] = row[64] & 1
                else:
                    pc = 0x5373d86
                    r["rax"] = row[64] >> 1
            else:
                assert i.address in (0x5373c94, 0x5373d8d)
                r.pop("rax", None)
            continue
        if op.startswith("j"):
            if op == "jmp" or {"je": z, "jne": not z, "ja": above, "jbe": not above, "jno": not overflow}[op]:
                pc = val(a)
            continue
        if op == "neg":
            x = -val(a)
            overflow = val(a) == 1 << 63
            z, above = x == 0, False
        elif op == "setne":
            x = int(not z)
        else:
            b, = rest
            if op in ("mov", "movabs"):
                x = val(b)
            elif op == "lea":
                x = addr(b)
            elif op == "xor":
                assert a.reg == b.reg
                x = 0
            elif op in ("test", "cmp", "sub"):
                u, v = val(a), val(b)
                z = (u & v == 0) if op == "test" else u == v
                above, ge = u > v, u >= v
                if op != "sub":
                    continue
                x = u - v
            elif op == "cmovae":
                x = val(b) if ge else val(a)
            elif op == "add":
                x = val(a) + val(b)
            elif op == "shl":
                x = val(a) << val(b)
            else:
                raise ValueError(op)
        if a.type == cs.CS_OP_MEM:
            mem[addr(a)] = x & mask
        else:
            key = name(a.reg)
            r[key] = ((r.get(key, 0) & ~255) | x) if a.size == 1 else x & mask
    raise ValueError("unexpected path")


headers = [(1 << 63, 0, 13, 99), (1 << 63, 0x4000, 3, 41), (0, 1, 0, 0)]
for capacity in range(1, 9):
    headers.extend((capacity, 0x10000, head, length)
                   for head in range(capacity) for length in range(capacity + 1))
# Synthetic heads at and above capacity exercise the single subtraction.
headers.extend([(7, 0x7000, 7, 2), (7, 0x7000, 12, 5)])
rows = [struct.pack("<8QB", *h, *headers[-1-j], flags)
        for j, h in enumerate(headers) for flags in range(4)]
expected = [trace(code, row) for row in rows]
target = Path("work/l1-shared-04")
sp.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j2",
        "--manifest-path", "src/node115-slice20-equal/Cargo.toml", "--target-dir", target], check=True)
lib = target/"release/libnode115_slice20_equal.rlib"
for opt in ("0", "3"):
    exe = target/("probe" + opt)
    sp.run(["rustc", "+1.95.0", "--edition=2024", here/"probe.rs", "-C", "opt-level="+opt,
            "--extern", f"node115_slice20_equal={lib}", "-o", exe], check=True)
    actual = sp.check_output([exe], input=b"".join(rows))
    assert actual == b"".join(expected)
    print("probe", opt, "matched", len(rows), "short reached", sum(len(t) == 81 for t in expected),
          "trace sha256", sha(actual))

for va, old, new in [(0x5373b38, 5, 4), (0x5373c9b, 0x74, 0x75), (0x5373d00, 0x77, 0x76)]:
    corrupt = bytearray(blobs[start])
    assert corrupt[va-start] == old
    corrupt[va-start] = new
    altered = decode(start, corrupt)
    changed = sum(trace(altered, row) != want for row, want in zip(rows, expected))
    assert changed > 0
    print("corrupted", hex(va), hex(old), "->", hex(new), "diverged", changed)
