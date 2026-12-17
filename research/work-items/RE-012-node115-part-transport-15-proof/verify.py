"""Static #115 refund slice vs the independently compiled crate example."""
import collections
import hashlib
import operator
from pathlib import Path
import struct
import subprocess

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run with assertions enabled")
root = Path(__file__).resolve().parents[3]
crate = root / "src/node115-packed-word-step"
target = root / "artifacts/node/115/hl-node"
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
print("capstone", cs.__version__, "pyelftools", elftools.__version__)
with target.open("rb") as f:
    assert hashlib.file_digest(f, "sha256").hexdigest() == sha
    print("node115", sha)
    f.seek(0)
    elf = ELFFile(f)

    def read(section, va, size):
        s = elf.get_section_by_name(section)
        offset = va - s["sh_addr"]
        assert 0 <= offset <= s["sh_size"] - size
        f.seek(s["sh_offset"] + offset)
        return f.read(size)

    # Common zPLR CIE with pcrel sdata4 FDE encoding.
    cie = 0x103d604
    header = read(".eh_frame", cie, 25)
    assert header[4:14] == b"\0\0\0\0\x01zPLR\0" and header[24] == 0x1b
    for va, start, end in [(0x12c741c, 0x4770f40, 0x47710d9),
                           (0x13d2a28, 0x5ce5310, 0x5ce56ec)]:
        length, back, delta, size = struct.unpack("<IIiI", read(".eh_frame", va, 16))
        assert length >= 12 and va + 4 - back == cie
        assert va + 8 + delta == start and start + size == end
        body = read(".text", start, size)
        rows = list(md.disasm(body, start))
        assert sum(i.size for i in rows) == size
        ins.update((i.address, i) for i in rows)
        print(f"FDE {va:x} [{start:x},{end:x})", len(rows), hashlib.sha256(body).hexdigest())


def path(pc, expected):
    for line in expected.splitlines():
        i = ins[pc]
        actual = i.mnemonic + " " + i.op_str
        print(f"{pc:x} {i.bytes.hex()} {actual}")
        assert actual == line, line
        pc += i.size
    return pc


path(0x4770f62, "mov rax, qword ptr [r15 + 0x30]")
assert path(0x4770f70, """test al, 1
jne 0x477100d
cmp rax, 2
jb 0x4771039
lea rcx, [rax - 2]
lock cmpxchg qword ptr [r15 + 0x30], rcx
jne 0x4770f70""") == 0x4770f8e
path(0x4770fe7, """call 0x4774c50
mov rax, qword ptr [rsp + 0x18]
test rax, rax
je 0x4771044""")
assert path(0x4771044, """movzx eax, byte ptr [rsp + 0x20]
mov byte ptr [rbx + 8], al
mov qword ptr [rbx], 0
lea r14, [r15 + 0x10]
mov cl, 1
xor eax, eax
lock cmpxchg byte ptr [r15 + 0x10], cl
jne 0x477108b
mov esi, 1
mov rdi, r14
mov rdx, r14
call 0x5ce5310""") == 0x4771073
path(0x5ce5321, """mov rbx, rdx
mov qword ptr [rsp + 8], rsi
mov qword ptr [rsp + 0x230], 0
test rsi, rsi
je 0x5ce5560
mov r14, rdi
xor ebp, ebp
jmp 0x5ce5361""")
path(0x5ce5361, """test rbx, rbx
jne 0x5ce5378""")
path(0x5ce5378, """cmp qword ptr [rsp + 0x230], 0x20
jb 0x5ce53c6""")
path(0x5ce53c6, """mov rdx, qword ptr [rbx + 0x10]
test rdx, rdx
je 0x5ce54a3""")
assert path(0x5ce54a3, """mov rax, qword ptr [rsp + 8]
test rax, rax
je 0x5ce54e2
movabs rdx, 0x2000000000000000
cmp rax, rdx
jae 0x5ce55ab
lea rcx, [rax + rax]
lock xadd qword ptr [r14 + 0x20], rcx
shr rcx, 1
add rcx, rax
cmp rcx, rdx
jae 0x5ce55d8
mov qword ptr [rsp + 8], 0""") == 0x5ce54e2
assert all(a in ins for a in [0x5ce55ab, 0x5ce55d8, 0x5ce54e2, 0x5ce5560])
limit = ins[0x5ce54ad].operands[1].imm
mask = (1 << 64) - 1
branch = {"jae": operator.ge, "ja": operator.gt}


def project(old, n, code):
    # Static register transfer for the checked slice. XADD returns old in RCX.
    word = old
    if not n:
        route = "NoRemainder"
    elif branch[code[0x5ce54ba].mnemonic](n, limit):
        route = "AmountRejected"
    else:
        word = (old + n + n) & mask
        rcx = (old >> code[0x5ce54ca].operands[1].imm) + n
        route = "TotalExceeded" if branch[code[0x5ce54d3].mnemonic](rcx, limit) else "Added"
    if word & code[0x4770f70].operands[1].imm:
        return route, word, "flag", word
    if word < code[0x4770f78].operands[1].imm:
        return route, word, "empty", word
    return route, word, "taken", word + code[0x4770f82].operands[1].mem.disp


cases = sorted({(w, n) for n in [0, 1, 2, 32, limit-1, limit, limit+1, mask]
                for base in [0, 2*limit, 2*(limit-n), 1 << 63, (1 << 64)-2*n]
                for w in [(base+d) & mask for d in range(-4, 6)]})
cmd = ["cargo", "+1.95.0", "run", "--quiet", "--locked", "--offline", "--release",
       "-j2", "--manifest-path", "src/node115-packed-word-step/Cargo.toml", "--example", "refund"]
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
print(" ".join(cmd))
out = subprocess.run(cmd, cwd=root, input="".join(f"{w} {n}\n" for w, n in cases),
                     text=True, stdout=subprocess.PIPE, check=True).stdout
lines = out.splitlines()
assert len(lines) == len(cases)


def mismatches(code):
    return [case for case, line in zip(cases, lines)
            if line != " ".join(map(str, project(*case, code)))]


assert not mismatches(ins)
print(len(cases), "matches", dict(collections.Counter(x.split()[0] for x in lines)))
for case, line in zip(cases, lines):
    if case in [(0, limit), (0, limit-1), (2*limit-2, 1), (mask, 1), (1, 1), (0, 1)]:
        print(case, "=>", line)
for pc in [0x5ce54ba, 0x5ce54d3]:
    corrupt = bytearray(ins[pc].bytes)
    corrupt[1] = 0x87  # change unsigned >= to > below the digest check
    mutant, = md.disasm(bytes(corrupt), pc)
    assert mutant.mnemonic == "ja" and mutant.op_str == ins[pc].op_str
    failures = mismatches({**ins, pc: mutant})
    assert failures
    print(f"rejected {pc:x} jae->ja", len(failures), "differences, first", failures[0])
