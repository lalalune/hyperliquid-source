"""Static base-zero path through #115's numeric conversion and option store."""
from pathlib import Path
import hashlib
import runpy

HERE = Path(__file__).resolve().parent
spin = runpy.run_path(str(HERE.parent / "spin-lock/replay.py"))
pair = spin["timed"]["arena"]["pair"]
from verify import SHA, TARGET, MASK, ELFFile, dest, show, read, MD, imported, cs, elftools


def load():
    if not (hashlib.sha256(TARGET.read_bytes()).hexdigest() == SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", SHA, cs.__version__, elftools.__version__)
    with TARGET.open("rb") as f:
        elf = ELFFile(f)
        code = pair.body(elf, 0x3864d8, 0x6349be0, 0x4f9c)
        code.update(pair.body(elf, 0x390b80, 0x63be700, 0x24e))
        code.update(pair.body(elf, 0x390c8c, 0x63bf680, 366))
        for pc, i in code.items():
            if (0x634a35d <= pc <= 0x634a37d or 0x634aec7 <= pc < 0x634aefc
                    or 0x634b7b1 <= pc <= 0x634b7cc or 0x634cc27 <= pc <= 0x634cc3c
                    or 0x63be700 <= pc < 0x63be94e or 0x63bf6a5 <= pc <= 0x63bf6f7):
                show(i)
        for pc in [0x634aec7, 0x63be7d0, 0x63be880]:
            if not (imported(elf, dest(code[pc])) == "__errno_location"):
                raise AssertionError()
        if not (imported(elf, dest(code[0x634a376])) == "strncmp"):
            raise AssertionError()
        if not (dest(code[0x634a37d]) == 0x634aec7):
            raise AssertionError()
        if not (dest(code[0x634aedf]) == 0x63be700):
            raise AssertionError()
        if not (code[0x634aecc].op_str == "edx, edx"):
            raise AssertionError()
        if not (code[0x634aed6].operands[1].imm == 0):
            raise AssertionError()
        for pc, addr in [(0x634a36f, 0x43242d), (0x634b7bb, 0x64ffc98), (0x63bf6c0, 0x64ffc98)]:
            i = code[pc]
            if not (pc + i.size + i.disp == addr):
                raise AssertionError()
        key = read(elf, ".rodata", 0x43242d, code[0x634a367].operands[1].imm)
        if not (key == b"mutex_max_spin"):
            raise AssertionError()
        if not (code[0x634b7c9].op_str == "qword ptr [rcx], rax"):
            raise AssertionError()
        print("key", key.hex(), "initial", read(elf, ".data", 0x64ffc98, 8).hex())
        return code


def convert(c, raw):
    # Project registers for base zero and non-null end pointer. Offsets
    # relative to rdi on entry. Calls obtaining errno are local events.
    data = raw + b'\0'
    pc = 0x63be72c
    start = ptr = value = sign = error = 0
    for _ in range(100 + 30 * len(data)):
        i = c[pc]
        at = pc
        pc += i.size
        op = i.mnemonic
        if op.startswith("j"):
            if {"jmp": True, "je": eq, "jne": not eq, "ja": not below and not eq,
                "jae": not below, "jb": below, "jbe": below or eq,
                "jg": greater, "jle": not greater}[op]:
                pc = dest(i)
        elif at in (0x63be72c, 0x63be750, 0x63be75f, 0x63be80d):
            b = data[start + i.disp]
        elif op in ("cmp", "test"):
            reg = i.op_str.split(",")[0]
            lhs = {"r8b": b, "edx": 0, "sil": sign, "r12": 1, "rbx": ptr,
                   "r11b": offset if reg == "r11b" else 0}.get(reg)
            if reg in ("dil", "r9b"):
                lhs = look
            if reg == "rax":
                lhs = a
            if op == "test":
                rhs = 0
            elif reg == "rbx":
                rhs = origin
            elif reg == "rax":
                rhs = base if i.op_str.endswith("rcx") else value
            else:
                rhs = i.operands[1].imm
            eq, below = lhs == rhs, lhs < rhs
            greater = (lhs - 256 if i.operands[0].size == 1 and lhs >= 128 else lhs) > rhs
        elif at == 0x63be755:
            start += 1
        elif at in (0x63be764, 0x63be817, 0x63be800, 0x63be8ba):
            ptr = start + i.disp
        elif at == 0x63be812:
            sign = 1
        elif i.op_str == "r13, rbx":
            origin = ptr
        elif i.op_str.startswith("ecx, "):
            base = i.operands[1].imm
        elif at == 0x63be788:
            a = data[ptr]
        elif at == 0x63be78b:
            offset = (a + i.disp) & 255
        elif at == 0x63be820:
            b = (a + i.disp) & 255
        elif at == 0x63be82a:
            look = (a + i.disp) & 255
        elif at in (0x63be799, 0x63be837, 0x63be860):
            a -= i.operands[1].imm
        elif at in (0x63be84c, 0x63be875):
            a = (a + base * value) & MASK
        elif at == 0x63be858:
            value = a
        elif at == 0x63be7a7:
            a = value
        elif op == "neg":
            a = -a & MASK
        elif op == "cmove" and eq:
            a = value
        elif at in (0x63be7be, 0x63be8a4, 0x63be7e7):
            return a, (0 if at == 0x63be7e7 else ptr), error
        elif at in (0x63be7d5, 0x63be885):
            error = i.operands[1].imm
        elif at in (0x63be7db, 0x63be88b):
            a = i.operands[1].imm & MASK
        elif at in (0x63be8c8, 0x63be911):
            look = data[ptr + i.disp]
        elif at in (0x63be8d4, 0x63be916):
            look = (look - i.operands[1].imm) & 255
        elif op == "and":
            eq = True  # edx = base argument = 0
        elif i.op_str.startswith("rbx, ") and op == "add":
            ptr += i.operands[1].imm
        elif at == 0x63be909:
            a = 0
        elif op == "movabs":
            bits = i.operands[1].imm
        elif op == "bt":
            below = bool(bits & (1 << look))
        elif op not in ("nop", "xor", "cdqe", "imul", "call", "cmove") and i.op_str != "r9, rdx":
            raise ValueError(hex(at), op, i.op_str)
    raise AssertionError("loop")


def trace(c, initial, raw):
    num, end, errno = convert(c, raw)
    signed = num - (1 << 64) if num >> 63 else num
    pc = 0x634aee9
    for flag, yes in [(errno != 0, "jne"), (end == len(raw), "je"),
                      (signed < c[0x634b7b1].operands[1].imm, "jl")]:
        if pc in (0x634aefc, 0x634cc27):
            break
        i = c[pc]
        pc = dest(i) if flag == (i.mnemonic == yes) else pc + i.size
        pc = {0x634aeeb: 0x634aef6, 0x634b7b1: 0x634b7b5}.get(pc, pc)
    if not (pc in (0x634aefc, 0x634cc27, 0x634b7bb)):
        raise AssertionError()
    ok = pc == 0x634b7bb
    limit = signed if ok else initial
    events = spin["trace"](c, 2, limit, limit, 0, 4, 0)
    return f"{int(ok)} {limit} {events.count('P')} {events[0]}"


if __name__ == "__main__":
    c = load()
    samples = [b"", b" ", b"-1", b"-2", b"0X", b"077", b"08", b"  +0xF",
               b"18446744073709551616", b"22000000000000000000", b"1\0", b"600 "]
    samples += [str(n).encode() for n in [-2**64, -2**63, 2**63-1, 2**63, 2**64-1]]
    samples += [p + bytes([b]) + b"1" for p in (b"", b"0", b"0x", b"-", b"1") for b in range(256)]
    for raw in samples[:17]:
        print(raw.hex(), convert(c, raw), trace(c, 600, raw))
    for pc, op in [(0x634aee9, "74"), (0x634aef6, "0f85"), (0x634b7b5, "0f8e"),
                   (0x63be852, "73"), (0x63be8e5, "b90a000000")]:
        i = c[pc]
        patch = bytes.fromhex(op)
        changed = next(MD.disasm(patch + i.bytes[len(patch):], pc))
        if not (changed.size == i.size):
            raise AssertionError()
        alt = {**c, pc: changed}
        witness = next(r for r in samples if trace(alt, 600, r) != trace(c, 600, r))
        print("rejected", hex(pc), changed.bytes.hex(), witness.hex() or "empty")
    pair.probe(HERE/"probe.rs", {f"{n} {r.hex()}": trace(c, n, r)
                                for n in [600, -1, 0] for r in samples})
