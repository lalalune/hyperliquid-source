"""Static dispatch and SysV stack argument replay. No execution of ELF code."""
from struct import unpack
from check import body, decoder, read

if not __debug__:
    raise RuntimeError("enable assertions")

body(0x616c010, 0x616d021, ((0x616c010, 0x616c1e2),
                           (0x616caa8, 0x616cabf), (0x616cd10, 0x616cd40)))
body(0x628dee0, 0x628def8)
body(0x628cec0, 0x628dedc, ((0x628cec0, 0x628cf58),))


def verify(get):
    def require(pc, expected):
        op = next(decoder.disasm(get(pc, 15), pc, 1))
        if (op.mnemonic + " " + op.op_str).strip() != expected:
            raise ValueError(hex(pc))
        return op

    require(0x616c01e, "mov r13, rsi")
    require(0x616c0a4, "movzx eax, byte ptr [r13 + 0x10]")
    require(0x616c0a9, "ja 0x616c0d0")
    for pc in (0x616c0b3, 0x616c0d8):
        require(pc - 8, "cmp al, 0x40")
        require(pc - 6, "ja 0x616c840")
        require(pc + 7, "movzx edx, al")
        require(pc + 10, "movsxd rdx, dword ptr [rcx + rdx*4]")
        require(pc + 14, "add rdx, rcx")
        require(pc + 17, "notrack jmp rdx")
        assert get(pc, 3) == bytes.fromhex("488d0d")
        base = pc + 7 + unpack("<i", get(pc+3, 4))[0]
        for kind in (7, 64):
            addr = base + kind*4
            raw = get(addr, 4)
            dest = base + unpack("<i", raw)[0]
            if dest != 0x616c0f0:
                raise ValueError(hex(addr))
            if get is read:
                print(f"table {base:x} kind {kind} at {addr:x} {raw.hex()} -> {dest:x}")
    for pc, ins in {
        0x616c116: "jns 0x616caa8", 0x616caba: "jmp 0x616c15b",
        0x616c142: "je 0x616c41f", 0x616c160: "je 0x616cd10",
        0x616cd3b: "jmp 0x616c195", 0x616c199: "mov rdi, qword ptr [r13]",
        0x616c1b2: "mov rdi, qword ptr [rdi + 8]", 0x616c1c6: "call 0x628dee0",
        0x628deee: "call 0x628cec0", 0x628cece: "mov r12, rdi",
        0x628cf05: "test r14, r14", 0x628cf08: "je 0x628cf27",
        0x628cf2c: "mov eax, dword ptr [r12 + 0x7598]",
    }.items():
        require(pc, ins)
    # Relative to RSP on wrapper entry, simulate only the stack adjustments.
    stack = {8: "dictSize"}
    sp = -int(require(0x628dee4, "sub rsp, 8").op_str.split(", ")[1])
    sp -= 8
    stack[sp] = int(require(0x628dee8, "push 0").op_str)
    require(0x628deea, "push qword ptr [rsp + 0x18]")
    stack[sp-8] = stack[sp+24]
    sp -= 16  # push and call
    for op in decoder.disasm(get(0x628cec0, 0x20), 0x628cec0):
        if op.mnemonic == "push":
            sp -= 8
        elif op.mnemonic == "sub" and op.op_str.startswith("rsp,"):
            sp -= int(op.op_str.split(", ")[1], 0)
    require(0x628cee0, "mov r14, qword ptr [rsp + 0xe8]")
    assert stack[sp+0xe0] == "dictSize" and stack[sp+0xe8] == 0
    if get is read:
        print(f"inner rsp={sp} arg7={stack[sp+0xe0]} arg8={stack[sp+0xe8]} next=628cf27")


verify(read)
for bad, offset in [(0x97ba7c, 0), (0x97bc64, 0), (0x616c1b2, 3),
                    (0x616c1c6, 1), (0x628dee8, 1), (0x628cf08, 0), (0x628cf2c, 4)]:
    def changed(pc, size):
        buf = bytearray(read(pc, size))
        if pc == bad:
            buf[offset] ^= 1
        return buf
    try:
        verify(changed)
    except ValueError as exc:
        assert str(exc) == hex(bad)
        print("rejected", exc, "byte", offset)
    else:
        raise AssertionError(hex(bad))
