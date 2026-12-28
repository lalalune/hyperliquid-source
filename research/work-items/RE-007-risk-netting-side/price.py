"""Static bounds for the fee report before payment rejection. No execution."""
from itertools import product

from joined import MOVE, P, decode, elf, need


def block(ops, start, end, *patterns):
    pc = start
    for pattern in patterns:
        ins = ops[pc]
        need(ins.mnemonic+" "+ins.op_str == pattern, (hex(pc), pattern))
        pc += ins.size
    need(pc == end, "block extent")


def compare(x, y):
    for ops, start in [(x, 0x21d), (y, 0x8c7)]:
        block(ops, 0x66, 0x6f, "test rbx, rbx", f"je {start:#x}")
    block(x, 0x21d, 0x224, "xor ebx, ebx", "jmp 0x429")
    block(x, 0x429, 0x445, "mov r14, qword ptr [rsp + 0x80]", "test rcx, rcx",
          "setg al", "cmp r14, rdx", "setae r10b", "xor r10b, al", "cmove r14, rdx")
    block(y, 0x8c2, 0x8e8, "test rcx, rcx", "je 0x8e8", "xor ebx, ebx",
          "mov r14, qword ptr [rsp + 0x80]", "test rcx, rcx", "jg 0x42a",
          "cmp r14, rdx", "jb 0x42f", "jmp 0x432")
    block(y, 0x42a, 0x432, "cmp r14, rdx", "jbe 0x432", "mov r14, rdx")
    for ops, off, err, short, panic, ok, save in [
        (x, 0x445, 0x689, 0x576, 0x584, 0x484, "r15"),
        (y, 0x432, 0x619, 0x514, 0x522, 0x471, "r12"),
    ]:
        block(ops, off, ok, "test r14, r14", f"js {err:#x}", "imul r14, rcx",
              f"jo {err:#x}", f"mov {save}, rdx", "mov rax, r14", "neg rax", "cmovs rax, r14",
              "mov r10d, dword ptr [rsi + 4]", "mov rdx, rax", "shr rdx, 0x20",
              f"je {short:#x}", "xor edx, edx", "div r10", "test rax, rax", f"js {panic:#x}")
        block(ops, short, panic, "xor edx, edx", "div r10d", "test rax, rax", f"jns {ok:#x}")
        block(ops, err, err+6, "mov dword ptr [rdi], 2")
    block(x, 0x484, 0x497, "mov r13, qword ptr [rsi + 8]", "mov r12, r13",
          "add r12, rax", "mov rdx, r15", "jo 0x5b3")
    block(y, 0x471, 0x481, "mov r13, qword ptr [rsi + 8]", "mov r15, r13",
          "add r15, rax", "jo 0x547")
    for ops, call, end, cash, acc, save, slot, test, err in [
        (x, 0x5f4, 0x629, "rbp", "r12", "r15", 24, 0x4a7, 0x689),
        (y, 0x584, 0x5b9, "r13", "r15", "r12", 16, 0x494, 0x619),
    ]:
        need(ops[call].mnemonic == "call" and ops[call].size == 6, "fee report")
        regs = [f"mov rdx, {save}", "mov rcx, qword ptr [rsp + 0x20]"]
        block(ops, call+6, end, f"mov rax, qword ptr [rsp + {slot:#x}]",
              *(regs if ops is y else regs[::-1]), f"mov r8, {acc}", "mov r9, rbp",
              "mov rsi, qword ptr [rsp + 8]", "mov rdi, qword ptr [rsp]", f"mov {acc}, r13",
              f"mov qword ptr [rsi + 8], {acc}", f"mov {cash}, r8", f"sub {cash}, rax",
              f"jno {test:#x}")
        block(ops, test, test+19, "test rdx, rdx", f"js {err:#x}", "imul rdx, rcx", f"jo {err:#x}")


def verify(t):
    raw = t.read(MOVE, t.fde_extent(MOVE))
    # events.py checks that the object used with the recorder is byte
    # identical to the full flat.log body. Keep offsets separate.
    rows = (P/"flat.log").read_text(encoding="utf-8").splitlines()
    obj, = [bytes.fromhex(s.split()[1]) for s in rows if s.startswith("object ")]
    need("target "+raw.hex() in rows, "flat target")
    x, y = decode(obj), decode(raw)
    compare(x, y)
    for positive, order in product([True, False], [-1, 0, 1]):
        # order compares unsigned cap against price. RCX is nonzero here.
        src = "price" if (order >= 0) == positive else "cap"
        tgt = "price" if (order > 0 if positive else order < 0) else "cap"
        need(src == tgt or order == 0, "non-tie")
        print("positive", positive, "order", order, "object", src, "target", tgt)
    for a, b, size in [(0x445, 0x432, 63), (0x576, 0x514, 14), (0x4a7, 0x494, 19)]:
        left, right = obj[a:a+size], raw[b:b+size]
        print("price", hex(a), hex(MOVE+b), size, "raw", sum(i==j for i,j in zip(left,right)),
              left.hex(), right.hex())
    for pc in [0x8d4, 0x8dd, 0x42d, 0x435, 0x43f, 0x45d, 0x46b, 0x51c, 0x47b, 0x5b3, 0x497, 0x4a1]:
        bad = bytearray(raw)
        bad[pc+(raw[pc] == 0x0f)] ^= 1
        try:
            compare(x, decode(bad))
        except ValueError:
            continue
        raise ValueError("inverted condition accepted")
    print("12 branch inversions rejected")
