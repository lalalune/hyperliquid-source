import re
def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


check_manifest()

"""Static #115 comparison. Run from the repository root with assertions enabled."""
import hashlib
import itertools
import struct
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone as cs
import elftools
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")
packet = Path(__file__).resolve().parent
source = Path("src/node115-liquidity-bucket/work_record.rs")
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(target.read_bytes()).hexdigest() == digest
print("RE-001 #3906 node115", digest)
print(sys.version.split()[0], cs.__version__, elftools.__version__,
      subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
print("work_record.rs", hashlib.sha256(source.read_bytes()).hexdigest())
with target.open("rb") as stream:
    elf = ELFFile(stream)
    code = elf.get_section_by_name(".text")
    text, va = code.data(), code["sh_addr"]
    eh = elf.get_section_by_name(".eh_frame")
    frames, origin = eh.data(), eh["sh_addr"]

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
family = [
    (0x2d1d600, 0x2c7e0b0, 0x2d1d880, 0x262ea30),
    (0x5185200, 0x5617ba0, 0x51866a0, 0x4e197a0),
    (0x5185480, 0x5617780, 0x5185700, 0x4e197a0),
]
wanted = set(itertools.chain.from_iterable(family))
ends = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    a, b, _, section, f, c, *_ = line.split("\t")
    if int(a, 16) not in wanted:
        continue
    a, b, f, c = (int(v, 16) for v in (a, b, f, c))
    size, back, rel, span = struct.unpack_from("<IIiI", frames, f-origin)
    assert section == ".text" and f+4-back == c and f+8+rel == a and a+span == b
    assert 12 <= size <= len(frames)-(f-origin)-4
    # These two CIEs encode the start as pcrel sdata4.
    field = {0xca6ed8: 16, 0x103d604: 24}[c]
    assert frames[c-origin+field] == 0x1b
    assert va <= a < b <= va+len(text) and a not in ends
    ends[a] = b
    print(f"FDE {f:x} CIE {c:x} [{a:x},{b:x})")
assert ends.keys() == wanted


def decode(addr, data):
    return {i.address: i for i in md.disasm(data, addr)}


def body(a):
    return decode(a, text[a-va:ends[a]-va])


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def call(insns, addr, dest):
    i = insns[addr]
    assert i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM
    assert i.operands[0].imm == dest
    show(i)


MASK = (1 << 64) - 1
BASE = 0x10000
STACK = 0x20000


def interpret(insns, inputs, reached):
    # Start at the first RDI load after stack allocation, with synthetic
    # disjoint memory. End immediately before the first call.
    regs = {"rdi": BASE, "rsp": STACK}
    mem = {BASE+8*j: v for j, v in enumerate(inputs)}

    def reg(name):
        return {"edi": "rdi", "esi": "rsi", "eax": "rax", "ecx": "rcx",
                "r8d": "r8", "cl": "rcx", "r8b": "r8"}.get(name, name)

    def address(op):
        m = op.mem
        value = regs[i.reg_name(m.base)] + m.disp
        if m.index:
            value += regs[i.reg_name(m.index)] * m.scale
        return value & MASK

    def read(op):
        if op.type == X86_OP_IMM:
            return op.imm
        if op.type == X86_OP_MEM:
            assert op.size == 8
            return mem[address(op)]
        name = i.reg_name(op.reg)
        return regs[reg(name)] & ((1 << (8*op.size))-1)

    pc = min(insns)
    for _ in range(80):
        reached.add(pc)
        i = insns[pc]
        pc += i.size
        m = i.mnemonic
        d, *args = i.operands
        if m == "call":
            p = regs["rdi"]
            assert set(mem) - {BASE+8*j for j in range(4)} == {p+8*j for j in range(9)}
            return tuple(mem[p+8*j] for j in range(9))
        if m in ("jno", "je", "ja", "jmp"):
            if (m == "jmp" or (m == "jno" and not overflow)
                    or (m == "je" and equal) or (m == "ja" and above)):
                pc = read(d)
            continue
        if m == "neg":
            overflow = read(d) == 1 << 63
            v = -read(d)
        elif m == "setne":
            v = int(not equal)
        else:
            s, = args
            if m == "xor":
                assert d.reg == s.reg
                v = 0
            elif m == "test":
                equal = (read(d) & read(s)) == 0
                continue
            elif m == "cmp":
                ge = read(d) >= read(s)
                above = read(d) > read(s)
                continue
            elif m == "cmova":
                v = read(s) if above else read(d)
            elif m == "cmovae":
                v = read(s) if ge else read(d)
            elif m == "sub":
                above = read(d) > read(s)
                v = read(d) - read(s)
            elif m == "add":
                v = read(d) + read(s)
            elif m == "lea":
                v = address(s)
            else:
                assert m == "mov"
                v = read(s)
        if d.type == X86_OP_MEM:
            assert d.size == 8 and address(d) >= STACK
            mem[address(d)] = v & MASK
        else:
            assert d.type == X86_OP_REG
            name = reg(i.reg_name(d.reg))
            if d.size == 1:
                # R8B is read only at byte width before full replacement.
                assert name == "r8" or regs[name] == 0
                v &= 255
            regs[name] = v & ((1 << (8*d.size))-1)
    raise AssertionError("no helper boundary")


def run():
    edge = [0, 1, 2, 7, 8, 9, 16, 1 << 63, (1 << 63)+1, MASK]
    rows = list(itertools.product(edge, [0, 0x1230, MASK-19], edge, edge))
    with TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp)/"libliquidity_work_record.rlib"
        exe = Path(tmp)/"probe"
        rust = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes"]
        subprocess.run([*rust, "--crate-type=rlib", "--crate-name=liquidity_work_record",
                        source, "-o", lib], check=True)
        subprocess.run([*rust, packet/"probe.rs", "--extern",
                        f"liquidity_work_record={lib}", "-o", exe], check=True)
        data = "".join(" ".join(map(str, row))+"\n" for row in rows)
        out = subprocess.check_output([exe], input=data, text=True)
        results = [tuple(map(int, line.split())) for line in out.splitlines()]
    print("Rust output SHA256", hashlib.sha256(out.encode()).hexdigest())
    for wrapper, timed, work, helper in family:
        w, t, h = map(body, (wrapper, timed, work))
        call(w, wrapper+0xec, work)
        call(w, wrapper+0x20c, timed)
        call(t, timed+0x44, work)
        first = next(i.address for i in h.values() if i.op_str == "rax, qword ptr [rdi]")
        stop = next(i.address for i in h.values() if i.mnemonic == "call")
        call(h, stop, helper)
        part = {a: i for a, i in h.items() if first <= a <= stop}
        raw = bytearray(text[first-va:stop+5-va])
        assert sum(i.size for i in part.values()) == len(raw)
        for i in part.values():
            if i.group(cs.CS_GRP_JUMP):
                assert i.operands[0].imm in part
            if work == family[0][2]:
                show(i)
        print(f"window {first:x}..{stop:x} plus call", hashlib.sha256(raw).hexdigest())
        seen = set()
        for row, result in zip(rows, results, strict=True):
            actual = interpret(part, row, seen)
            assert actual == result, (row, actual, result)
        assert seen == part.keys()
        print(len(rows), "matched records;", len(seen), "instructions visited including call")
        # Change head >= capacity to head > capacity (CMOVAE -> CMOVA).
        cmov, = [i for i in part.values() if i.mnemonic == "cmovae"]
        pos = cmov.address-first+2
        assert raw[pos] == 0x43
        raw[pos] = 0x47
        damaged = decode(first, raw)
        assert damaged[cmov.address].mnemonic == "cmova"
        row = (8, 0x1230, 8, 1)
        result = results[rows.index(row)]
        bad = interpret(damaged, row, set())
        assert bad != result
        print(f"corrupt {first+pos:x} 43->47", row, result, "!=", bad)


run()
