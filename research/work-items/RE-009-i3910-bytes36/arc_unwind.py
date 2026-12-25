"""Derive the Bytecode Arc unwind model from its unlinked code and the Rust x86-64 ABI."""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from sealed import require


def encode(n):
    require(0 <= n < 16384, "ULEB range")
    return bytes([n]) if n < 128 else bytes([128 | (n & 127), n >> 7])


def program(insns):
    # LLVM's push and pop unwind directives for this register-only frame.
    out = bytearray()
    last = 0
    cfa = 8
    stack = []
    codes = {"rbx": 3, "r14": 14, "r15": 15}

    def advance(pc, offset):
        nonlocal last
        skip = pc-last
        require(0 < skip < 256, "advance")
        out.extend([0x40+skip] if skip < 64 else [2, skip])
        out.extend([14, offset])
        last = pc

    for ins in insns[:3]:
        require(ins.mnemonic == "push", "callee saved")
        stack.append(ins.op_str)
        cfa += 8
        advance(ins.address+ins.size, cfa)
    for name in reversed(stack):
        out.extend([0x80+codes[name], stack.index(name)+2])
    exits = 0
    for i, ins in enumerate(insns):
        if ins.mnemonic != "pop":
            continue
        require(ins.op_str == stack[cfa//8-2], "restore order")
        cfa -= 8
        advance(ins.address+ins.size, cfa)
        if cfa == 8:
            jump = insns[i+1]
            require(jump.mnemonic in ("jmp", "ret"), "epilogue")
            cfa = (1+len(stack))*8
            advance(jump.address+jump.size, cfa)
            exits += 1
    require(exits == 2, "normal and sized-free epilogues")
    return bytes(out)


def arc_unwind(arc, cie):
    b = bytes.fromhex(arc["body"])
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(b, 0))
    require(sum(i.size for i in ins) == len(b), "Arc disassembly")
    tail = b"\x04"+bytes(4)+program(ins)
    tail += bytes(-len(tail) % 4)
    frame = struct.pack("<IIII", len(tail)+12, 0, 0, len(b))+tail
    # The two panic_fmt invokes begin at their message LEA as in the
    # unlinked signed-transaction sibling. A sized free cannot unwind.
    calls = [x for x in ins if x.mnemonic == "call"]
    virtual = calls[0]
    require(virtual.op_str == "qword ptr [rax + 0x20]", "virtual byte release")
    panic = [j for j, x in enumerate(ins) if any(x.address+2 == o and s.endswith("panic_fmt")
                                                  for o, s, _, _ in arc["fields"])]
    one, two = panic
    require(all([i.mnemonic for i in ins[k-3:k+1]] == ["lea", "lea", "mov", "call"]
                for k in panic), "panic setup")
    cleanup, = [x for x in calls if any(x.address+2 == o and s.endswith("panic_in_cleanup")
                                          for o, s, _, _ in arc["fields"])]
    first = ins[one+2]
    require(ins[one+1].mnemonic == "jmp" and first.mnemonic == "mov" and
            first.op_str == "r14, rax" and ins[two+1].mnemonic == "ud2", "landing pad layout")
    weak = cleanup.address + cleanup.size
    require(any(x.mnemonic == "jmp" and x.op_str == hex(weak) for x in ins), "weak cleanup entry")
    after = ins[two+1].address
    sites = [
        (virtual.address, virtual.size, first.address, 0),
        (ins[one-3].address, ins[one+1].address-ins[one-3].address, weak, 0),
        (ins[two-3].address, after-ins[two-3].address, cleanup.address, 1),
        (after, len(b)-after, 0, 0),
    ]
    actions = b"".join(encode(n) for site in sites for n in site)
    rest = b"\x01"+encode(len(actions))+actions+b"\x7f\x00"
    rest += bytes(-(3+len(rest)) % 4)
    exception = b"\xff\x9b"+encode(len(rest))+rest+bytes(4)
    return dict(cie=cie, fde=frame.hex(), lsda=exception.hex(), sites=[list(row) for row in sites])
