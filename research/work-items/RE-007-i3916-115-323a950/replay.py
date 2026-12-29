"""Static #115 ReferenceOracle map call / unwind cross-check. Read order.rs output on stdin."""
import hashlib
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

if not __debug__:
    raise SystemExit("assertions required")
packet = Path(__file__).resolve().parent
node = Path(sys.argv[1] if len(sys.argv) > 1 else "artifacts/node/115/hl-node")
start, end = 0x323a950, 0x323cf32
with node.open("rb") as f:
    digest = hashlib.file_digest(f, "sha256").hexdigest()
    assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("RE-007 #3916 node115", digest)

    def read(off, size):
        f.seek(off)
        return f.read(size)

    # File offsets equal VAs for these data sections. .text VA = offset + 0x1000.
    frame = 0x11d8c5c
    size, back, pc, length, aug, delta = struct.unpack("<IIiIBi", read(frame, 21))
    cie = frame + 4 - back
    assert read(cie + 4, 13) == b"\0\0\0\0\x01zPLR\0\x01\x78\x10"
    assert read(cie + 23, 2) == b"\x1b\x1b"
    assert (size, frame + 8 + pc, length, aug) == (80, start, end - start, 4)
    lsda = frame + 17 + delta
    assert lsda == 0x2a6410 and read(lsda, 2) == b"\xff\x9b"
    p = lsda + 2

    def uleb():
        global p
        value = 0
        for shift in range(0, 35, 7):
            b = read(p, 1)[0]
            p += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError("overlong ULEB")

    uleb()  # type table offset
    assert read(p, 1) == b"\x01"
    p += 1
    count = uleb()
    stop = p + count
    rows = []
    while p < stop:
        a, n, pad, action = [uleb() for _ in range(4)]
        rows.append((start + a, start + a + n, start + pad if pad else 0, action))
    assert p == stop
    print("FDE", hex(frame), hex(start), hex(end), "LSDA", hex(lsda), len(rows), "rows")
    body = read(start - 4096, length)
    baseline = (packet / "baseline.log").read_text(encoding="utf-8").strip()
    assert hashlib.sha256(body).hexdigest() == baseline.split()[3]
    print(baseline)
    table = read(0x6f56d0, 20)
    names = {a: read(a, n) for a, n in [(0x79626a, 3), (0x79626d, 3),
                                         (0x796270, 3), (0x459efc, 4)]}
    assert read(0x43351a, 18) == b"\x11duplicate field `"

fields = ["ktm", "utl", "roc", "pxdg"]
slots = ["qword ptr [rsp + 0x260]", "qword ptr [rsp + 0x2a0]", "r15", "qword ptr [rsp + 0x280]"]
helpers = [0x31e31c0, 0x32df8a0, 0x3319ce0, 0x335e990]
drops = [0x3021080, 0x3031880, 0x3032e70, 0x3030230]
outputs = sys.stdin.read().splitlines()
assert len(outputs) == 16
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def check(code, data, unwind, verbose=False):
    ins = {i.address: i for i in md.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == length

    def take(a, op, args=None):
        i = ins[a]
        assert i.mnemonic == op and (args is None or i.op_str == args), (hex(a), i.op_str)
        if verbose:
            print(hex(a), i.bytes.hex(), op, i.op_str)
        return a + i.size

    def rip(a, reg):
        assert ins[a].op_str.startswith(reg + ", [rip ")
        return a + ins[a].size + ins[a].disp

    def landing(a, expected):
        hits = [r for r in unwind if r[0] <= a and a + ins[a].size <= r[1]]
        assert len(hits) == 1 and hits[0][2:] == (expected, 0)
        if verbose:
            print("LSDA", *map(hex, hits[0]))

    base = rip(0x323b26a, "rcx")
    assert base == 0x6f56d0
    a = take(0x323b26a, "lea")
    a = take(a, "movsxd", "rax, dword ptr [rcx + rax*4]")
    a = take(a, "add", "rax, rcx")
    take(a, "jmp", "rax")
    restore = [("mov", "rax, qword ptr [rsp + 0x10]"), ("mov", "qword ptr [rsp + 0x78], rax"),
               ("movzx", "eax, byte ptr [rsp + 7]"), ("mov", "byte ptr [rsp + 0x80], al"),
               ("movzx", "eax, byte ptr [rsp + 8]"), ("mov", "byte ptr [rsp + 0x81], al")]
    arms = [base + d for d in struct.unpack("<5i", data)]
    assert arms[4] == 0x323b384
    for j, name in enumerate(fields):
        if verbose:
            print("arm", j, name, data[4*j:4*j+4].hex())
        a = take(arms[j], "movabs", "rax, 0x8000000000000001")
        a = take(a, "cmp", slots[j] + ", rax")
        dup = ins[a].operands[0].imm
        a = take(a, "jne")
        if j == 2:
            a = take(a, "mov", "r15, rax")
        else:
            a = take(a, "movzx", "edx, byte ptr [r14 + 0x24]")
        a = take(a, "lea", "rdi, [rsp + 0x110]")
        a = take(a, "mov", "rsi, r14")
        if j == 2:
            a = take(a, "xor", "edx, edx")
        take(a, "call", hex(helpers[j]))
        landing(a, 0x323ce73)
        other = [i.address for i in ins.values() if i.mnemonic == "call"
                 and i.op_str == hex(helpers[j]) and i.address != a]
        assert len(other) == 1
        take(other[0], "call")
        a = dup
        for op, args in restore:
            a = take(a, op, args)
        assert names[rip(a, "rax")] == name.encode()
        a = take(a, "lea")
        for op, args in [("mov", "qword ptr [rsp + 0x40], rax"),
                         ("mov", f"qword ptr [rsp + 0x48], {len(name)}"),
                         ("lea", "rax, [rsp + 0x40]"), ("mov", "qword ptr [rsp + 0x1c0], rax"),
                         ("lea", None), ("mov", "qword ptr [rsp + 0x1c8], rax"), ("mov", "r14b, 1")]:
            a = take(a, op, args)
        assert rip(a, "rsi") == 0x43351a
        a = take(a, "lea")
        a = take(a, "lea", "rdi, [rsp + 0x110]")
        a = take(a, "lea", "rdx, [rsp + 0x1c0]")
        a = take(a, "mov", "r13b, 1")
        take(a, "call", "0x3046740")
        landing(a, 0x323ce6e)

    a = take(0x323ce6e, "mov", "rbx, rax")
    take(a, "jmp", "0x323ce9e")
    a = take(0x323ce73, "mov", "rbx, rax")
    for op, args in restore:
        a = take(a, op, args)
    a = take(a, "mov", "r14b, 1")
    a = take(a, "mov", "r13b, 1")
    assert a == 0x323ce9e
    order = []
    while a < 0x323cf24:
        a = take(a, "movabs", "rax, 0x8000000000000001")
        j = slots.index(ins[a].op_str.split(",")[0])
        order.append(j)
        a = take(a, "cmp", slots[j] + ", rax")
        skip = ins[a].operands[0].imm
        a = take(a, "je")
        if j < 2:
            reg = ["r14b", "r13b"][j]
            a = take(a, "test", f"{reg}, {reg}")
            a = take(a, "je", hex(skip))
        arg = ["0x260", "0x2a0", "0x78", "0x280"][j]
        a = take(a, "lea", f"rdi, [rsp + {arg}]")
        a = take(a, "call", hex(drops[j]))
        assert a == skip
    a = take(a, "mov", "rdi, rbx")
    take(a, "call", "0x63f0a50")
    for mask, line in enumerate(outputs):
        expected = [fields[j] for j in order if mask & (1 << j)]
        assert line.split() == [str(mask)] + expected
        if verbose:
            print("Rust agrees", line)


check(body, table, rows, True)
bad_rows = [(a, b, 0x323ce6e if pad == 0x323ce73 else pad, act) for a, b, pad, act in rows]
bad_code = bytearray(body)
bad_code[0x323ced3 + 1 - start] ^= 1
for label, code, data, unwind in [
        ("ktm/utl swap", body, table[4:8] + table[:4] + table[8:], rows),
        ("skip restore", body, table, bad_rows),
        ("roc drop displacement", bad_code, table, rows)]:
    try:
        check(code, data, unwind)
    except AssertionError:
        print("rejected", label)
    else:
        raise RuntimeError(label)
