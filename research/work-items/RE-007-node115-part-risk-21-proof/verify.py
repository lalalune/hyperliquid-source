"""Run from checkout root with Python 3, pyelftools and Capstone."""
import hashlib
import subprocess
from pathlib import Path

import capstone
import elftools
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-007", target, digest, "capstone", capstone.__version__, "elftools", elftools.__version__)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
start = 0x4487910
decoded = {}
with target.open("rb") as f:
    elf = ELFFile(f)
    dwarf = elf.get_dwarf_info()
    s = dwarf.eh_frame_sec
    frames = CallFrameInfo(s.stream, s.size, s.address, dwarf.structs, for_eh_frame=True)
    text = elf.get_section_by_name(".text")

    def read(va, size):
        offset = va - text["sh_addr"]
        assert 0 <= offset <= text["sh_size"] - size
        f.seek(text["sh_offset"] + offset)
        return f.read(size)

    for record, lo, hi in [(0xebcd44, start, 0x4487da8), (0xe05b40, 0x3708fc0, 0x37090d5),
                           (0xe37e18, 0x3903190, 0x3903309)]:
        h = frames._parse_entry_at(record - s.address).header
        assert (h.initial_location, h.address_range) == (lo, hi - lo)
        print(f"FDE {record:x} [{lo:x},{hi:x})")
        body = read(lo, hi - lo)
        ins = list(md.disasm(body, lo))
        assert ins[-1].address + ins[-1].size == hi
        decoded.update((i.address, i) for i in ins)
        if lo == start:
            caller = body
            boundaries = {i.address for i in ins}
            for i in ins:
                if i.group(capstone.CS_GRP_JUMP):
                    assert i.operands[0].imm in boundaries
    decoded.update((i.address, i) for i in md.disasm(read(0x2419fde, 6), 0x2419fde))

relocs = subprocess.check_output(["objdump", "-R", str(target)], text=True).splitlines()
for slot, suffix in [(0x64e5b50, "R_X86_64_RELATIVE  *ABS*+0x0000000004487910"),
                     (0x64dfb50, "R_X86_64_GLOB_DAT  memcmp@GLIBC_2.2.5")]:
    line, = [r for r in relocs if r.startswith(f"{slot:016x} ")]
    assert line.rstrip().endswith(suffix), line
    print(line.rstrip())

for va in [0x2419fde, 0x4487ada, 0x4487c98, 0x39031bb]:
    i = decoded[va]
    assert i.address + i.size + i.disp == (0x64e5b50 if va == 0x2419fde else 0x64dfb50)
    print(f"{va:x}", i.mnemonic, i.op_str)

# Pin operand provenance, the two equal-key exits and the helper effects.
for line in """4487933 mov eax, dword ptr [rcx + 0x108]
4487939 mov dword ptr [rsp + 0x120], eax
4487940 movups xmm0, xmmword ptr [rcx + 0xf8]
4487947 movaps xmmword ptr [rsp + 0x110], xmm0
4487952 jne 0x4487d8f
448795e lea rdx, [rcx + 0xf8]
448799a mov qword ptr [rsp + 0x88], rdx
4487a1a call 0x4717ed0
4487a1f mov qword ptr [rsp + 0xb0], rax
4487a27 mov rax, qword ptr [rax + 0x20]
4487a2b mov qword ptr [rsp + 0xa8], rax
4487a51 mov rcx, qword ptr [rsp + 0x88]
4487a9c mov eax, dword ptr [rcx + 0x10]
4487a9f mov dword ptr [rsp + 0xd0], eax
4487aa6 movups xmm0, xmmword ptr [rcx]
4487aa9 movaps xmmword ptr [rsp + 0xc0], xmm0
4487ad2 lea rbp, [rsp + 0xc0]
4487ab1 mov r12, qword ptr [r14 + 0x128]
4487b1e mov edx, 0x14
4487b26 call r15
4487b44 test eax, eax
4487b4b je 0x4487be6
4487b8a lea rax, [r14 + 0x128]
4487bb7 mov qword ptr [rsp + 0x28], rax
4487be1 call 0x3708fc0
4487c00 mov rbx, qword ptr [rsp + 0xb0]
4487c08 mov rdi, rbx
4487c1e call 0x4203320
4487c23 mov rax, qword ptr [rbx + 0x20]
4487c27 cmp qword ptr [rsp + 0xa8], 0
4487c32 test rax, rax
4487c3b add r14, 0x110
4487c42 lea rsi, [rsp + 0x110]
4487c4d call 0x3903190
4487c57 test rax, rax
4487c60 mov rcx, qword ptr [rsp + 0x88]
4487c68 mov eax, dword ptr [rcx + 0x10]
4487c6b mov dword ptr [rsp + 0x70], eax
4487c6f movups xmm0, xmmword ptr [rcx]
4487c72 movaps xmmword ptr [rsp + 0x60], xmm0
4487c77 mov r15, qword ptr [r14 + 0x110]
4487c93 lea r14, [rsp + 0x60]
4487cde mov edx, 0x14
4487ce6 call rbp
4487d03 test eax, eax
4487d05 je 0x4487d8f
4487d36 add r14, 0x110
4487d60 mov qword ptr [rsp + 0x28], r14
4487d8a call 0x3708fc0
4487da6 jmp 0x4487d36
3709018 mov r15, qword ptr [r14]
370902c mov r15, qword ptr [r14]
3709089 inc qword ptr [r15 + 0x10]
39031fe mov edx, 0x14
3903206 call r13
3903226 jne 0x3903235
3903228 jmp 0x3903256
390323e jb 0x39032d2
3903288 call 0x35bac20
390328d dec qword ptr [rbx + 0x10]""".splitlines():
    address, expected = line.split(" ", 1)
    i = decoded[int(address, 16)]
    assert i.mnemonic + " " + i.op_str == expected, (line, i.mnemonic, i.op_str)
    print(address, i.bytes.hex(), i.mnemonic, i.op_str)


def classify(code, before, after):
    # Follow the direct conditional edges until skip, remove or ensure.
    pc = 0x4487c27
    while pc not in (0x4487d8f, 0x4487c3b, 0x4487c60):
        zero = {0x4487c27: before, 0x4487c32: after, 0x4487c57: after}[pc] == 0
        branch = code[pc + code[pc].size]
        assert branch.mnemonic in ("je", "jne")
        taken = zero == (branch.mnemonic == "je")
        pc = branch.operands[0].imm if taken else branch.address + branch.size
    return {0x4487d8f: None, 0x4487c3b: 0, 0x4487c60: 1}[pc]


for va in (0x4487c30, 0x4487c35, 0x4487c5a):
    print(f"{va:x}", decoded[va].bytes.hex(), decoded[va].mnemonic, decoded[va].op_str)
cmd = "cargo +1.95.0 test --locked --offline -j2 --manifest-path src/node115-position-transition/Cargo.toml --test account_indexes -- --nocapture --test-threads=1"
print(cmd)
log = subprocess.check_output(cmd.split(), text=True)
rows = [tuple(map(int, line.rsplit("matrix ", 1)[1].split())) for line in log.splitlines() if "matrix " in line]
values = (0, 1, 2**64 - 1)
assert [r[:3] for r in rows] == [(a, b, p) for a in values for b in values for p in (0, 1)]


def differences(code):
    errors = []
    for a, b, present, actual in rows:
        action = classify(code, a, b)
        expected = present if action is None else action
        if code is decoded:
            print(a, b, present, "target", expected, "rust", actual)
        if actual != expected:
            errors.append((a, b, present, actual, expected))
    return errors


assert not differences(decoded)
bad = bytearray(caller)
offset = 0x4487c35 - start
assert bad[offset:offset+2] == b"\x0f\x85"
bad[offset+1] ^= 1
errors = differences({i.address: i for i in md.disasm(bad, start)})
assert len(errors) == 6, errors
print("18 matched. Corrupt caller JNE -> JE at 4487c35 rejected:", len(errors), "mismatches", errors[0])
