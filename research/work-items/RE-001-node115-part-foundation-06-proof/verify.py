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

EXPECTED_OFFLINE_TXT_EXACT = ['RE-001 #3906 node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '3.12.3 5.0.7 0.32 rustc 1.95.0 (59807616e 2026-04-14)', 'work_record.rs e90f0e7c649286687c5b115b222f4706488fb58da6e7654624309b9c40724c6e', 'FDE 11258d0 CIE 103d604 [262ea30,262ec7c)', 'FDE 118e2cc CIE 103d604 [2c7e0b0,2c7e4cf)', 'FDE d91540 CIE ca6ed8 [2d1d600,2d1d876)', 'FDE 119bbf4 CIE 103d604 [2d1d880,2d1ea5a)', 'FDE 1300b44 CIE 103d604 [4e197a0,4e199ec)', 'FDE f59758 CIE ca6ed8 [5185200,5185476)', 'FDE f597a8 CIE ca6ed8 [5185480,51856f6)', 'FDE 1327b90 CIE 103d604 [5185700,5186698)', 'FDE 1327be4 CIE 103d604 [51866a0,5187638)', 'FDE 135f6ec CIE 103d604 [5617780,5617b9f)', 'FDE 135f740 CIE 103d604 [5617ba0,5617fbf)', 'Rust output SHA256 7eacb1768d5634699ecaa72a54635fb72f497ad0b2f420aabf1a29a8d28b7757', '2d1d6ec e88f010000 call 0x2d1d880', '2d1d80c e89f08f6ff call 0x2c7e0b0', '2c7e0f4 e887f70900 call 0x2d1d880', '2d1d97a e8b11091ff call 0x262ea30', '2d1d89e 488b07 mov rax, qword ptr [rdi]', '2d1d8a1 4889c1 mov rcx, rax', '2d1d8a4 48f7d9 neg rcx', '2d1d8a7 7124 jno 0x2d1d8cd', '2d1d8a9 488b4708 mov rax, qword ptr [rdi + 8]', '2d1d8ad 31c9 xor ecx, ecx', '2d1d8af 4889c6 mov rsi, rax', '2d1d8b2 4885c0 test rax, rax', '2d1d8b5 410f95c0 setne r8b', '2d1d8b9 7404 je 0x2d1d8bf', '2d1d8bb 488b7718 mov rsi, qword ptr [rdi + 0x18]', '2d1d8bf 488b5710 mov rdx, qword ptr [rdi + 0x10]', '2d1d8c3 4488c1 mov cl, r8b', '2d1d8c6 31ff xor edi, edi', '2d1d8c8 4989c8 mov r8, rcx', '2d1d8cb eb59 jmp 0x2d1d926', '2d1d8cd 488b5718 mov rdx, qword ptr [rdi + 0x18]', '2d1d8d1 4885d2 test rdx, rdx', '2d1d8d4 7428 je 0x2d1d8fe', '2d1d8d6 488b4f10 mov rcx, qword ptr [rdi + 0x10]', '2d1d8da 31f6 xor esi, esi', '2d1d8dc 4839c1 cmp rcx, rax', '2d1d8df 480f43f0 cmovae rsi, rax', '2d1d8e3 4829f1 sub rcx, rsi', '2d1d8e6 4989c0 mov r8, rax', '2d1d8e9 4929c8 sub r8, rcx', '2d1d8ec 4889d6 mov rsi, rdx', '2d1d8ef 4c29c6 sub rsi, r8', '2d1d8f2 7710 ja 0x2d1d904', '2d1d8f4 4801ca add rdx, rcx', '2d1d8f7 31f6 xor esi, esi', '2d1d8f9 4889d0 mov rax, rdx', '2d1d8fc eb06 jmp 0x2d1d904', '2d1d8fe 31c9 xor ecx, ecx', '2d1d900 31c0 xor eax, eax', '2d1d902 31f6 xor esi, esi', '2d1d904 488b5708 mov rdx, qword ptr [rdi + 8]', '2d1d908 488d0c89 lea rcx, [rcx + rcx*4]', '2d1d90c 488d3cca lea rdi, [rdx + rcx*8]', '2d1d910 488d0480 lea rax, [rax + rax*4]', '2d1d914 488d04c2 lea rax, [rdx + rax*8]', '2d1d918 488d0cb6 lea rcx, [rsi + rsi*4]', '2d1d91c 488d0cca lea rcx, [rdx + rcx*8]', '2d1d920 41b802000000 mov r8d, 2', '2d1d926 4c89842408020000 mov qword ptr [rsp + 0x208], r8', '2d1d92e 4889bc2410020000 mov qword ptr [rsp + 0x210], rdi', '2d1d936 4889842418020000 mov qword ptr [rsp + 0x218], rax', '2d1d93e 4889942420020000 mov qword ptr [rsp + 0x220], rdx', '2d1d946 48898c2428020000 mov qword ptr [rsp + 0x228], rcx', '2d1d94e 48c784243002000000000000 mov qword ptr [rsp + 0x230], 0', '2d1d95a 4889842438020000 mov qword ptr [rsp + 0x238], rax', '2d1d962 4889942440020000 mov qword ptr [rsp + 0x240], rdx', '2d1d96a 4889b42448020000 mov qword ptr [rsp + 0x248], rsi', '2d1d972 488dbc2408020000 lea rdi, [rsp + 0x208]', '2d1d97a e8b11091ff call 0x262ea30', 'window 2d1d89e..2d1d97a plus call a679748bc5d9883e4e1c49c0281992ab2fa2b47453c140265786e3b3c566be8b', '3000 matched records; 55 instructions visited including call', 'corrupt 2d1d8e1 43->47 (8, 4656, 8, 1) (2, 4656, 4696, 4656, 4656, 0, 4696, 4656, 0) != (2, 4976, 4976, 4656, 4696, 0, 4976, 4656, 1)', '51852ec e8af130000 call 0x51866a0', '518540c e88f274900 call 0x5617ba0', '5617be4 e8b7eab6ff call 0x51866a0', '5186798 e80330c9ff call 0x4e197a0', 'window 51866bc..5186798 plus call 3469ef4b19ef106e0f1931347d2ab8348e7b1f48439fd6887c81e2696be9c39f', '3000 matched records; 55 instructions visited including call', 'corrupt 51866ff 43->47 (8, 4656, 8, 1) (2, 4656, 4696, 4656, 4656, 0, 4696, 4656, 0) != (2, 4976, 4976, 4656, 4696, 0, 4976, 4656, 1)', '518556c e88f010000 call 0x5185700', '518568c e8ef204900 call 0x5617780', '56177c4 e837dfb6ff call 0x5185700', '51857f8 e8a33fc9ff call 0x4e197a0', 'window 518571c..51857f8 plus call dedee8408167c167d1b234d4804d9ef6bd1ab4b5c39f953a9d7a9798238cfee7', '3000 matched records; 55 instructions visited including call', 'corrupt 518575f 43->47 (8, 4656, 8, 1) (2, 4656, 4696, 4656, 4656, 0, 4696, 4656, 0) != (2, 4976, 4976, 4656, 4696, 0, 4976, 4656, 1)']

def offline_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_TXT_EXACT else 'offline.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_txt_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
    raise AssertionError('offline.txt exact mismatch')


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
