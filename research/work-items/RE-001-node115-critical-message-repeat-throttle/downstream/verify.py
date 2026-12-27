"""RE-001 #3906. Static successor and operand checks, no target execution."""
import hashlib
from pathlib import Path

import capstone as cs

EXPECTED_AFTER_LOG_EXACT = ['RE-001 #3906 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 Capstone 4.0.2', "0x4399c8 b'\\xc0\\x0b ERROR >>> \\xc0\\x04 @@ \\xc0\\x17 @@ [n_logs_swallowed: \\xc0\\x03]\\n\\n\\x00'", "0x44d458 b'\\xc0( (not alerting because alerted recently)\\x00'", '1507f21 4885f6 test rsi, rsi', '1507f24 0f842d0b0000 je 0x1508a57', '150802e 4c3b842438010000 cmp r8, qword ptr [rsp + 0x138]', '1508036 0f841f0a0000 je 0x1508a5b', '1508a57 31c0 xor eax, eax', '1508a59 eb02 jmp 0x1508a5d', '1508a5b b001 mov al, 1', '154ce54 8b6f08 mov ebp, dword ptr [rdi + 8]', '154ce57 85ed test ebp, ebp', '154ce59 0f845f010000 je 0x154cfbe', '154cfbe 4883c308 add rbx, 8', '154cfc2 418b4608 mov eax, dword ptr [r14 + 8]', '154cfc6 894308 mov dword ptr [rbx + 8], eax', '154cfc9 498b06 mov rax, qword ptr [r14]', '154cfcc 488903 mov qword ptr [rbx], rax', '154cfcf b001 mov al, 1', 'long=0 AL=0 -> 0x150a610, AL!=0 via 0x150a3dc -> 0x150a3e2', 'long=0 AL=0 -> 0x150a610, AL!=0 via 0x150a8cf -> 0x150a3e2', 'long=1 AL=0 -> 0x150a3fd, AL!=0 via 0x150a3dc -> 0x150a8d5', 'long=1 AL=0 -> 0x150a3fd, AL!=0 via 0x150a8cf -> 0x150a8d5', '1509f76 ff157c6bfd04 call qword ptr [rip + 0x4fd6b7c]', '1509f7c 8844240e mov byte ptr [rsp + 0xe], al', '1509fa4 3401 xor al, 1', '1509fbd 480f45d1 cmovne rdx, rcx', '1509fc1 498994c480010000 mov qword ptr [r12 + rax*8 + 0x180], rdx', '150a18f 418856f8 mov byte ptr [r14 - 8], dl', '150a1a1 480f45c8 cmovne rcx, rax', '150a1a5 49894ed8 mov qword ptr [r14 - 0x28], rcx', '150a1b8 4008d5 or bpl, dl', '150a1c0 0f85d3010000 jne 0x150a399', '150a399 84d2 test dl, dl', '150a39b 7455 je 0x150a3f2', '150a3b2 e839ad0400 call 0x15550f0', '150a3cf 4c8b9c2410010000 mov r11, qword ptr [rsp + 0x110]', '150a3dc 0f85f3040000 jne 0x150a8d5', '150a3e2 c746e800000000 mov dword ptr [rsi - 0x18], 0', '150a3e9 4c895ef8 mov qword ptr [rsi - 8], r11', '150a3f7 0f8413020000 je 0x150a610', '150a610 488b842410010000 mov rax, qword ptr [rsp + 0x110]', '150a618 4889842480010000 mov qword ptr [rsp + 0x180], rax', '150a6b9 488d05982df4fe lea rax, [rip - 0x10bd268]', '150a6d8 488d842480010000 lea rax, [rsp + 0x180]', '150a6e0 4889842488010000 mov qword ptr [rsp + 0x188], rax', '150a73c 488d842488010000 lea rax, [rsp + 0x188]', '150a744 48898424a0000000 mov qword ptr [rsp + 0xa0], rax', '150a75b 488d3d66f2f2fe lea rdi, [rip - 0x10d0d9a]', '150a767 ff157b63fd04 call qword ptr [rip + 0x4fd637b]', '150a7f2 4c8b9c2410010000 mov r11, qword ptr [rsp + 0x110]', '150a8cf 0f840dfbffff je 0x150a3e2', '150a8d5 c746d000000000 mov dword ptr [rsi - 0x30], 0', 'rejected 0x1509fbf xor 1: 0x1509fbd', 'rejected 0x150a1a3 xor 1: 0x150a1a1', 'rejected 0x150a39b xor 1: zero helper', 'rejected 0x150a3dd xor 1: 0x150a3dc', 'rejected 0x150a3e4 xor 1: date', 'rejected 0x150a3ec xor 1: restore', 'rejected 0x150a3f8 xor 1: normal route', 'rejected 0x150a614 xor 1: 0x150a610', 'rejected 0x150a6dc xor 1: 0x150a6d8', 'rejected 0x150a740 xor 1: 0x150a73c', 'rejected 0x150a75e xor 1: template', 'rejected 0x150a8d0 xor 1: 0x150a8cf']

def after_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_AFTER_LOG_EXACT else 'after.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if after_log_exact_mismatch(open(_exact_dir / 'after.log').read().splitlines()):
    raise AssertionError('after.log exact mismatch')


ELF = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x1509B70, 0x150ACF5
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def successor(ins, zero):
    """Resolve a reviewed JE/JNE given the preceding test's zero flag."""
    assert ins.mnemonic in ("je", "jne")
    if zero == (ins.mnemonic == "je"):
        return ins.operands[0].imm
    return ins.address + ins.size


def check(body, report=False):
    code = {i.address: i for i in decoder.disasm(body, START)}
    assert len(code) == 861 and sum(i.size for i in code.values()) == END - START
    for inc, fallback, va in ((0x1509FB3, 0x1509FB6, 0x1509FBD),
                              (0x150A197, 0x150A19A, 0x150A1A1)):
        assert code[inc].mnemonic == "inc"
        assert code[fallback].operands[1].imm == -1
        assert code[va].mnemonic == "cmovne", hex(va)
    assert code[0x1509FC1].operands[0].mem.disp == 0x180
    assert code[0x150A1A5].operands[0].mem.disp == -0x28
    for va in (0x150A079, 0x150A17A, 0x150A394):
        assert code[va].operands[1].mem.disp == code[0x1509F7C].operands[0].mem.disp
    for va in (0x150A3D7, 0x150A3F2, 0x150A8CA):
        assert code[va].operands[0].mem.disp == code[0x1509D85].operands[0].mem.disp
    assert code[0x150A399].op_str == "dl, dl"
    assert successor(code[0x150A39B], True) == 0x150A3F2, "zero helper"
    assert successor(code[0x150A39B], False) == 0x150A39D, "nonzero helper"
    assert code[0x150A3B2].operands[0].imm == code[0x1509C3A].operands[0].imm == 0x15550F0
    for long in (False, True):
        normal = successor(code[0x150A3F7], not long)
        assert normal == (0x150A3FD if long else 0x150A610), "normal route"
        for branch, load in ((0x150A3DC, 0x150A3CF), (0x150A8CF, 0x150A7F2)):
            dest = successor(code[branch], not long)
            assert dest == (0x150A8D5 if long else 0x150A3E2), hex(branch)
            clear = code[dest]
            assert clear.operands[0].size == 4 and clear.operands[1].imm == 0
            assert clear.operands[0].mem.disp == (-0x30 if long else -0x18), "date"
            tail = dest + clear.size
            if not long:
                assert code[load].operands[1].mem.disp == code[0x1509DA6].operands[0].mem.disp
                store = code[tail]
                assert store.op_str == "qword ptr [rsi - 8], r11", "restore"
                tail += store.size
            assert code[tail].mnemonic == "jmp" and code[tail].operands[0].imm == 0x150A8F1
            if report:
                print(f"long={int(long)} AL=0 -> {normal:#x}, AL!=0 via {branch:#x} -> {dest:#x}")
    # Pairs of stack writes and later reads / address calculations.
    for write, read, offset in ((0x1509DA6, 0x150A610, 0x110),
                                (0x150A618, 0x150A6D8, 0x180),
                                (0x150A6E0, 0x150A73C, 0x188)):
        assert code[write].operands[0].mem.disp == offset, hex(write)
        assert code[read].operands[1].mem.disp == offset, hex(read)
    assert code[0x150A744].operands[0].mem.disp == 0xA0
    assert code[0x150A762].operands[1].mem.disp == 0x70
    for va, target in ((0x150A6B9, 0x44D458), (0x150A75B, 0x4399C8)):
        i = code[va]
        assert va + i.size + i.operands[1].mem.disp == target, "template"
    if report:
        for va in (0x1509F76, 0x1509F7C, 0x1509FA4, 0x1509FBD, 0x1509FC1,
                   0x150A18F, 0x150A1A1, 0x150A1A5, 0x150A1B8, 0x150A1C0,
                   0x150A399, 0x150A39B, 0x150A3B2, 0x150A3CF, 0x150A3DC,
                   0x150A3E2, 0x150A3E9, 0x150A3F7, 0x150A610, 0x150A618,
                   0x150A6B9, 0x150A6D8, 0x150A6E0, 0x150A73C, 0x150A744,
                   0x150A75B, 0x150A767, 0x150A7F2, 0x150A8CF, 0x150A8D5):
            i = code[va]
            print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("requires Python assertions")
    image = ELF.read_bytes()
    assert hashlib.sha256(image).hexdigest() == SHA
    print("RE-001 #3906 node #115", SHA, "Capstone", cs.__version__)
    for addr, marker in ((0x4399C8, b"n_logs_swallowed"), (0x44D458, b"not alerting")):
        template = image[addr:image.index(0, addr) + 1]
        assert marker in template
        print(hex(addr), repr(template))
    body = bytearray(image[START - 0x1000:END - 0x1000])
    for lo, hi in ((0x1507F21, 0x1507F2A), (0x150802E, 0x150803C),
                   (0x1508A57, 0x1508A5D), (0x154CE54, 0x154CE5F),
                   (0x154CFBE, 0x154CFD1)):
        for i in decoder.disasm(image[lo - 0x1000:hi - 0x1000], lo):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    check(body, True)
    for va in (0x1509FBF, 0x150A1A3, 0x150A39B, 0x150A3DD, 0x150A3E4,
               0x150A3EC, 0x150A3F8, 0x150A614, 0x150A6DC, 0x150A740,
               0x150A75E, 0x150A8D0):
        changed = body.copy()
        changed[va - START] ^= 1
        try:
            check(changed)
        except AssertionError as error:
            print(f"rejected {va:#x} xor 1: {error}")
        else:
            raise AssertionError(f"missed change at {va:#x}")
