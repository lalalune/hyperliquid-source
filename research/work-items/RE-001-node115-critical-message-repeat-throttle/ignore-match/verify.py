"""RE-001 #3906. Check selected static links from ignore rules to short retry."""
import hashlib
from pathlib import Path
import subprocess

import capstone as cs

EXPECTED_BEFORE_LOG_EXACT = ['50f8093e48501c696f516c430262371d02aefccb', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', 'This is a normal-return path analysis. The nested matching rules, complete', 'key equality, formatter internals, external effects and long configuration', 'branches remain open. Next check the nonempty nested match predicate.', '67da301f48627c1720213aa492080224dac64a68b02cd7e7ce6630f39eb70ca9  work/w8downstream', '67da301f48627c1720213aa492080224dac64a68b02cd7e7ce6630f39eb70ca9  research/work-items/RE-001-node115-critical-message-repeat-throttle/downstream/after.log', '0x1507f10\t0x1508af7\t3047\t.text\t0xcb1618\t0xca6ed8\t\t1819', '0x1509b70\t0x150acf5\t4485\t.text\t0x104b8d8\t0x103d604\t0x176100\t1829', '0x150c020\t0x150c1de\t446\t.text\t0x104ba54\t0x103d604\t0x17623c\t1843', '0x150cd90\t0x150ce81\t241\t.text\t0xcb1aac\t0xca6ed8\t\t1859', '0x1544990\t0x1544af2\t354\t.text\t0x104fb20\t0x103d604\t0x1794a0\t2518', '0x154a360\t0x154a89d\t1341\t.text\t0x1050058\t0x103d604\t0x179830\t2542', '0x154ce40\t0x154cfe0\t416\t.text\t0xcb5f70\t0xca6ed8\t\t2555', '0x1680500\t0x16806c0\t448\t.text\t0xcc2f48\t0xca6ed8\t\t5381', '0x1688780\t0x1688797\t23\t.text\t0xcc39b0\t0xca6ed8\t\t5463', 'Python 3.12.3', 'GNU readelf (GNU Binutils for Ubuntu) 2.42']

def before_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BEFORE_LOG_EXACT else 'before.log'

EXPECTED_AFTER_LOG_EXACT = ['RE-001 #3906 Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 Capstone 4.0.2', '1507f10..1508af7 693 instructions', '1509b70..150acf5 861 instructions', '150c020..150c1de 81 instructions', '154a360..154a89d 276 instructions', '154ce40..154cfe0 111 instructions', '1688780..1688797 6 instructions', '1680500..16806c0 138 instructions', '00000000063fbf80  0000000000000008 R_X86_64_RELATIVE                         46587f', '00000000064df6e8  0000000000000008 R_X86_64_RELATIVE                         141e3a0', '00000000064df6f0  0000000000000008 R_X86_64_RELATIVE                         1680500', '00000000064e0008  0000000000000008 R_X86_64_RELATIVE                         154ce40', '00000000064e0af8  0000000000000008 R_X86_64_RELATIVE                         1507f10', '00000000064e0b10  0000000000000008 R_X86_64_RELATIVE                         1688780', '00000000064df9f8  0000000b00000006 R_X86_64_GLOB_DAT      0000000000000000 bcmp@GLIBC_2.2.5 + 0', "0x46587f b'crit_msg_ignore'", "0x4399ba b'\\xc0\\x06label=\\xc0\\x02: \\xc0\\x00'", "0x431560 b'\\xc0\\xc0\\x01 \\xc0\\x00'", '154a3b7 488d0dc21beb04 lea rcx, [rip + 0x4eb1bc2]', '154a535 e8a694fbff call 0x15039e0', '154a53f 4c8b642410 mov r12, qword ptr [rsp + 0x10]', '154a561 488b4c2418 mov rcx, qword ptr [rsp + 0x18]', '154a56b 4c89642440 mov qword ptr [rsp + 0x40], r12', '154a570 48894c2448 mov qword ptr [rsp + 0x48], rcx', '154a58d 488b4c2448 mov rcx, qword ptr [rsp + 0x48]', '154a592 48894c2470 mov qword ptr [rsp + 0x70], rcx', '154a5a1 488b4c2440 mov rcx, qword ptr [rsp + 0x40]', '154a5a6 48894c2468 mov qword ptr [rsp + 0x68], rcx', '154a6bf 488b442468 mov rax, qword ptr [rsp + 0x68]', '154a6c4 48894320 mov qword ptr [rbx + 0x20], rax', '154a6c8 488b442470 mov rax, qword ptr [rsp + 0x70]', '154a6cd 48894328 mov qword ptr [rbx + 0x28], rax', '154a682 48c7432008000000 mov qword ptr [rbx + 0x20], 8', '154a68a 48c7432800000000 mov qword ptr [rbx + 0x28], 0', '150c035 e826e30300 call 0x154a360', '150c079 0f10542420 movups xmm2, xmmword ptr [rsp + 0x20]', '150c08b 0f115350 movups xmmword ptr [rbx + 0x50], xmm2', '1509e17 488d359cfbf2fe lea rsi, [rip - 0x10d0464]', '1509e35 41ffd6 call r14', '1509e44 48c78424c000000001000000 mov qword ptr [rsp + 0xc0], 1', '1688787 488b17 mov rdx, qword ptr [rdi]', '168878a 488b4f08 mov rcx, qword ptr [rdi + 8]', '1688791 ff25596fe504 jmp qword ptr [rip + 0x4e56f59]', '168051a f6c301 test bl, 1', '168051d 0f8568010000 jne 0x168068b', '168068b 48d1eb shr rbx, 1', '1509e7d 488d35dc76f2fe lea rsi, [rip - 0x10d8924]', '1509e84 488d7c2470 lea rdi, [rsp + 0x70]', '1509e8e 41ffd6 call r14', '1509e9b 488b442478 mov rax, qword ptr [rsp + 0x78]', '1509ea0 48898424e0000000 mov qword ptr [rsp + 0xe0], rax', '1509ea8 488b9c2480000000 mov rbx, qword ptr [rsp + 0x80]', '1509f5e 498b7c2450 mov rdi, qword ptr [r12 + 0x50]', '1509f63 498b742458 mov rsi, qword ptr [r12 + 0x58]', '1509f68 4c89fa mov rdx, r15', '1509f6b 488b8c24e0000000 mov rcx, qword ptr [rsp + 0xe0]', '1509f73 4989d8 mov r8, rbx', '1509f76 ff157c6bfd04 call qword ptr [rip + 0x4fd6b7c]', '1509f7c 8844240e mov byte ptr [rsp + 0xe], al', '150a1b8 4008d5 or bpl, dl', '150a1c0 0f85d3010000 jne 0x150a399', '150a399 84d2 test dl, dl', '150a39b 7455 je 0x150a3f2', '1507f2a 4d89c1 mov r9, r8', '1507f2d 4989ca mov r10, rcx', '1507fe9 4c8b4008 mov r8, qword ptr [rax + 8]', '1507fed 488b4010 mov rax, qword ptr [rax + 0x10]', '1508020 4983c018 add r8, 0x18', '1508024 40f6c501 test bpl, 1', '1508028 0f8472ffffff je 0x1507fa0', '150802e 4c3b842438010000 cmp r8, qword ptr [rsp + 0x138]', '1508036 0f841f0a0000 je 0x1508a5b', '150803c 4d8b6810 mov r13, qword ptr [r8 + 0x10]', '1508040 40b501 mov bpl, 1', '1508046 74d8 je 0x1508020', '1508048 4d8b6008 mov r12, qword ptr [r8 + 8]', '150804c 4d39cd cmp r13, r9', '150804f 733f jae 0x1508090', '1508070 4138040a cmp byte ptr [r10 + rcx], al', '1508074 74aa je 0x1508020', '1508090 0f850affffff jne 0x1507fa0', '15080a2 ff155079fd04 call qword ptr [rip + 0x4fd7950]', '15080b7 400f94c5 sete bpl', '15081fc ff15f677fd04 call qword ptr [rip + 0x4fd77f6]', '1508204 0f841b030000 je 0x1508525', '150820a 49ffc6 inc r14', '150820d 48ffcb dec rbx', '1508210 4939dd cmp r13, rbx', '1508220 76ce jbe 0x15081f0', '1508222 e979fdffff jmp 0x1507fa0', '150823d ff15757afd04 call qword ptr [rip + 0x4fd7a75]', '15083bb 443a2419 cmp r12b, byte ptr [rcx + rbx]', '1508407 3a1c0a cmp bl, byte ptr [rdx + rcx]', '15084c2 433a0c2f cmp cl, byte ptr [r15 + r13]', '1508509 413a4c2d00 cmp cl, byte ptr [r13 + rbp]', '150851d 40b501 mov bpl, 1', '1508520 e9e0faffff jmp 0x1508005', '1508906 e885440000 call 0x150cd90', '1508918 4008c5 or bpl, al', '150891b e900f7ffff jmp 0x1508020', '1508a57 31c0 xor eax, eax', '1508a5b b001 mov al, 1', '1509d8d 498d7ee0 lea rdi, [r14 - 0x20]', '1509da0 0f84dd020000 je 0x150a083', '150a0ab e984080000 jmp 0x150a934', '150a3e2 c746e800000000 mov dword ptr [rsi - 0x18], 0', '154ce54 8b6f08 mov ebp, dword ptr [rdi + 8]', '154ce59 0f845f010000 je 0x154cfbe', '154cfb6 31c0 xor eax, eax', '154cfb8 eb17 jmp 0x154cfd1', '154cfbe 4883c308 add rbx, 8', '154cfc6 894308 mov dword ptr [rbx + 8], eax', '154cfcc 488903 mov qword ptr [rbx], rax', '154cfcf b001 mov al, 1', 'rejected 150c079 0f10542421 movups xmm2, xmmword ptr [rsp + 0x21]', 'rejected 150a1c0 0f84d3010000 je 0x150a399', 'rejected 1509f7c 8844240f mov byte ptr [rsp + 0xf], al', 'rejected 154a6c4 48894321 mov qword ptr [rbx + 0x21], rax', 'rejected 1509f63 498b742459 mov rsi, qword ptr [r12 + 0x59]', 'rejected 1509e9b 488b442479 mov rax, qword ptr [rsp + 0x79]', 'rejected 1509f76 ff157d6bfd04 call qword ptr [rip + 0x4fd6b7d]', 'rejected 1508028 0f8572ffffff jne 0x1507fa0', 'rejected 1508036 0f851f0a0000 jne 0x1508a5b', 'rejected 1508046 75d8 jne 0x1508020', 'rejected 1508090 0f840affffff je 0x1507fa0', 'rejected 15080b7 400f95c5 setne bpl', 'rejected 1508220 77ce ja 0x15081f0', 'rejected 1508906 e884440000 call 0x150cd8f', 'rejected 1509da0 0f85dd020000 jne 0x150a083', 'rejected 150a3e2 c746e900000000 mov dword ptr [rsi - 0x17], 0', 'rejected 154ce59 0f855f010000 jne 0x154cfbe', 'rejected 154cfb8 eb16 jmp 0x154cfd0']

def after_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_AFTER_LOG_EXACT else 'after.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if before_log_exact_mismatch(open(_exact_dir / 'before.log').read().splitlines()):
    raise AssertionError('before.log exact mismatch')
if after_log_exact_mismatch(open(_exact_dir / 'after.log').read().splitlines()):
    raise AssertionError('after.log exact mismatch')


elf = Path("artifacts/node/115/hl-node")
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise SystemExit("requires assertions")
image = elf.read_bytes()
assert hashlib.sha256(image).hexdigest() == sha
print("RE-001 #3906 Linux x86-64 #115", sha, "Capstone", cs.__version__)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
code = {}
for start, end in [(0x1507f10, 0x1508af7), (0x1509b70, 0x150acf5),
                   (0x150c020, 0x150c1de), (0x154a360, 0x154a89d),
                   (0x154ce40, 0x154cfe0), (0x1688780, 0x1688797),
                   (0x1680500, 0x16806c0)]:
    body = image[start - 4096:end - 4096]
    ins = list(decoder.disasm(body, start))
    assert sum(i.size for i in ins) == len(body)
    code.update((i.address, i) for i in ins)
    print(f"{start:x}..{end:x}", len(ins), "instructions")

slots = {0x63fbf80: 0x46587f, 0x64df6e8: 0x141e3a0, 0x64e0b10: 0x1688780,
         0x64df6f0: 0x1680500, 0x64e0af8: 0x1507f10, 0x64e0008: 0x154ce40,
         0x64df9f8: "bcmp@GLIBC_2.2.5"}
for line in subprocess.check_output(["readelf", "-rW", elf], text=True).splitlines():
    fields = line.split()
    if not fields or len(fields[0]) != 16:
        continue
    slot = int(fields[0], 16)
    if slot in slots:
        expected = slots.pop(slot)
        if isinstance(expected, int):
            assert fields[2] == "R_X86_64_RELATIVE" and int(fields[3], 16) == expected
        else:
            assert fields[2] == "R_X86_64_GLOB_DAT" and fields[4] == expected
        print(line.rstrip())
assert not slots
assert int.from_bytes(image[0x63f9f88:0x63f9f90], "little") == 15
for va, value in [(0x46587f, b"crit_msg_ignore"), (0x4399ba, b"\xc0\x06label=\xc0\x02: \xc0\0"),
                  (0x431560, b"\xc0\xc0\x01 \xc0\0")]:
    assert image[va:va + len(value)] == value
    print(hex(va), repr(value))


def check(c):
    def rip(va):
        i = c[va]
        mem = i.operands[-1].mem
        assert mem.base == cs.x86.X86_REG_RIP
        return va + i.size + mem.disp

    def disp(va, operand):
        return c[va].operands[operand].mem.disp

    assert rip(0x154a3b7) == 0x63fbf80 and c[0x150c035].op_str == "0x154a360"
    # First tracker starts at +0x30. Link its reader output and fallback to the call.
    for read, empty, load in [(0x154a6c4, 0x154a682, 0x1509f5e),
                              (0x154a6cd, 0x154a68a, 0x1509f63)]:
        assert disp(read, 0) == disp(empty, 0) == disp(load, 1) - 0x30
    assert disp(0x150c079, 1) == disp(0x154a6c4, 0)
    assert c[0x150c079].operands[0].reg == c[0x150c08b].operands[1].reg
    assert disp(0x150c08b, 0) == disp(0x1509f5e, 1) == 0x50
    assert rip(0x1509e17) == 0x4399ba and rip(0x1509e7d) == 0x431560
    assert rip(0x1509e1e) == 0x64df6e8 and rip(0x1509e0b) == 0x64e0b10
    assert rip(0x1688791) == 0x64df6f0
    assert c[0x1509e44].operands[1].imm == 1 and c[0x168068b].op_str == "rbx, 1"
    second = disp(0x1509e84, 1)
    assert disp(0x1509e9b, 1) == second + 8 and disp(0x1509ea8, 1) == second + 16
    assert disp(0x1509ea0, 0) == disp(0x1509f6b, 1) and c[0x1509f73].op_str == "r8, rbx"
    assert rip(0x1509f76) == 0x64e0af8 and c[0x1509f68].op_str == "rdx, r15"
    assert rip(0x15080a2) == rip(0x15081fc) == 0x64df9f8
    assert [v for v, i in c.items() if i.mnemonic == "call" and i.op_str == "0x150cd90"] == [
        0x15086b9, 0x1508742, 0x15087a8, 0x15087f0, 0x1508893, 0x1508906]
    # Only the successful short gate reaches the matching logic.
    for read in (0x150a079, 0x150a17a, 0x150a394):
        assert disp(read, 1) == disp(0x1509f7c, 0) == 14
    assert disp(0x1509d8d, 1) + disp(0x154ce54, 1) == disp(0x150a3e2, 0) == -24
    assert rip(0x1509d94) == 0x64e0008
    for va, expected in [
        (0x1507f2a, "mov r9, r8"), (0x1507f2d, "mov r10, rcx"),
        (0x150803c, "mov r13, qword ptr [r8 + 0x10]"), (0x1508040, "mov bpl, 1"),
        (0x1508048, "mov r12, qword ptr [r8 + 8]"), (0x150804c, "cmp r13, r9"),
        (0x1508020, "add r8, 0x18"), (0x1508024, "test bpl, 1"),
        (0x1508028, "je 0x1507fa0"), (0x1508036, "je 0x1508a5b"),
        (0x1508046, "je 0x1508020"), (0x150804f, "jae 0x1508090"),
        (0x1508074, "je 0x1508020"), (0x1508090, "jne 0x1507fa0"),
        (0x15080b7, "sete bpl"), (0x1508204, "je 0x1508525"),
        (0x1508220, "jbe 0x15081f0"), (0x1508222, "jmp 0x1507fa0"),
        (0x1508a5b, "mov al, 1"), (0x1509da0, "je 0x150a083"),
        (0x150a1b8, "or bpl, dl"), (0x150a1c0, "jne 0x150a399"),
        (0x150a399, "test dl, dl"), (0x150a39b, "je 0x150a3f2"),
        (0x150a3e2, "mov dword ptr [rsi - 0x18], 0"),
        (0x154cfbe, "add rbx, 8"), (0x154cfcc, "mov qword ptr [rbx], rax"),
        (0x150a0ab, "jmp 0x150a934"), (0x154cfb8, "jmp 0x154cfd1"),
        (0x154ce59, "je 0x154cfbe"), (0x154cfcf, "mov al, 1")]:
        assert (c[va].mnemonic + " " + c[va].op_str) == expected, hex(va)


check(code)
for va in (0x154a3b7, 0x154a535, 0x154a53f, 0x154a561, 0x154a56b, 0x154a570,
           0x154a58d, 0x154a592, 0x154a5a1, 0x154a5a6, 0x154a6bf, 0x154a6c4, 0x154a6c8, 0x154a6cd, 0x154a682, 0x154a68a,
           0x150c035, 0x150c079, 0x150c08b, 0x1509e17, 0x1509e35, 0x1509e44,
           0x1688787, 0x168878a, 0x1688791, 0x168051a, 0x168051d, 0x168068b,
           0x1509e7d, 0x1509e84, 0x1509e8e,
           0x1509e9b, 0x1509ea0, 0x1509ea8, 0x1509f5e, 0x1509f63, 0x1509f68,
           0x1509f6b, 0x1509f73, 0x1509f76, 0x1509f7c, 0x150a1b8, 0x150a1c0,
           0x150a399, 0x150a39b, 0x1507f2a, 0x1507f2d, 0x1507fe9, 0x1507fed, 0x1508020,
           0x1508024, 0x1508028, 0x150802e, 0x1508036, 0x150803c, 0x1508040,
           0x1508046, 0x1508048, 0x150804c, 0x150804f, 0x1508070, 0x1508074,
           0x1508090, 0x15080a2, 0x15080b7, 0x15081fc, 0x1508204, 0x150820a,
           0x150820d, 0x1508210, 0x1508220, 0x1508222, 0x150823d, 0x15083bb,
           0x1508407, 0x15084c2, 0x1508509, 0x150851d, 0x1508520, 0x1508906, 0x1508918,
           0x150891b, 0x1508a57, 0x1508a5b, 0x1509d8d, 0x1509da0, 0x150a0ab, 0x150a3e2, 0x154ce54,
           0x154ce59, 0x154cfb6, 0x154cfb8, 0x154cfbe, 0x154cfc6, 0x154cfcc, 0x154cfcf):
    i = code[va]
    print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

for va, offset in [(0x150c079, 4), (0x150a1c0, 1), (0x1509f7c, 3),
                   (0x154a6c4, 3), (0x1509f63, 4), (0x1509e9b, 4), (0x1509f76, 2),
                   (0x1508028, 1), (0x1508036, 1), (0x1508046, 0), (0x1508090, 1),
                   (0x15080b7, 2), (0x1508220, 0), (0x1508906, 1), (0x1509da0, 1),
                   (0x150a3e2, 2), (0x154ce59, 1), (0x154cfb8, 1)]:
    raw = bytearray(code[va].bytes)
    raw[offset] ^= 1
    edit = next(decoder.disasm(raw, va))
    try:
        check(code | {va: edit})
    except AssertionError:
        print(f"rejected {va:x} {raw.hex()} {edit.mnemonic} {edit.op_str}")
    else:
        raise AssertionError(f"missed edit at {va:x}")
