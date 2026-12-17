"""Static Linux #115 fee scaler call and exception table proof. MIT."""
import hashlib
from pathlib import Path
import struct
import sys
import capstone

if not __debug__:
    raise RuntimeError("requires assertions")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from elfview import View

sha = lambda data: hashlib.sha256(data).hexdigest()
v = View("artifacts/node/115/hl-node")
digest = sha(v.b)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, sys.version.split()[0], "capstone", capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def signed(x):
    return struct.unpack("<i", v.read(x, 4))[0]


def exception_table(start):
    a, _, size = v.sections[".eh_frame_hdr"]
    assert v.read(a, 4).hex() == "011b033b"
    entry, = [p for p in range(a + 12, a + size, 8) if a + signed(p) == start]
    f = a + signed(entry + 4)
    c = f + 4 - signed(f + 4)
    for addr in (c, f):
        print(hex(addr), v.read(addr, 4 + signed(addr)).hex())
    assert v.read(c + 8, 6) == b"\1zPLR\0"
    assert v.read(c + 23, 2) == b"\x1b\x1b" and v.read(f + 16, 1) == b"\4"
    assert f + 8 + signed(f + 8) == start
    end = start + signed(f + 12)
    assert v.fde(start) == (start, end)
    lsda = f + 17 + signed(f + 17)
    assert v.read(lsda, 3) == b"\xff\xff\1"
    pos = lsda + 3

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            byte = v.read(pos, 1)[0]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("oversized ULEB")

    stop = uleb() + pos
    rows = []
    while pos < stop:
        low, length, pad, action = [uleb() for _ in range(4)]
        rows.append((start + low, start + low + length, start + pad if pad else 0, action))
    assert pos == stop
    print(hex(lsda), v.read(lsda, stop - lsda).hex(), "rows", len(rows))
    return rows


def decode(start, end):
    data = v.read(start, end - start)
    ins = {x.address: x for x in md.disasm(data, start)}
    assert b"".join(x.bytes for x in ins.values()) == data
    for x in ins.values():
        print(f"{x.address:x} {x.bytes.hex()} {x.mnemonic} {x.op_str}".rstrip())
    return ins


a, off, size = v.sections[".rela.dyn"]
rel = {}
for p in range(off, off + size, 24):
    slot, kind, add = struct.unpack_from("<QQq", v.b, p)
    if kind == 8:
        rel[slot] = add, v.b[p:p+24].hex()


def edge(ins, slot, target):
    assert ins.mnemonic == "call" and ins.op_str.startswith("qword ptr [rip")
    assert ins.address + ins.size + ins.disp == slot
    assert rel[slot][0] == target
    print(hex(ins.address), "->", hex(slot), rel[slot][1], "->", hex(target))


def check_rows(rows):
    assert rows == [(0x46a696c, 0x46a6979, 0x46a69a2, 0),
                    (0x46a697b, 0x46a6988, 0x46a69a0, 0),
                    (0x46a698a, 0x46a6997, 0x46a6999, 0),
                    (0x46a6997, 0x46a69cf, 0, 0)]


def verify():
    start = 0x46a6860
    rows = exception_table(start)
    check_rows(rows)
    body = decode(start, 0x46a69cf)
    assert len(body) == 100
    loc = 0x6493610
    path = b"l1/src/fees/compute.rs"
    assert v.read(rel[loc][0], len(path)) == path
    assert struct.unpack("<QII", v.read(loc+8, 16)) == (len(path), 45, 42)
    print(path, rel[loc][1], v.read(loc, 24).hex())
    for low, high, pad, action in rows[:3]:
        print("cleanup", hex(low), hex(high), hex(pad), action)
        assert pad in body and body[low].mnemonic == "lea"
        assert low + 7 + body[low].disp == loc
        edge(body[high-6], 0x64df830, 0x1680c10)
    edge(body[0x46a69be], 0x64df4a0, 0x635de30)
    unwrap = decode(0x1680c10, 0x1680c29)
    edge(unwrap[0x1680c23], 0x64df730, 0x1680e60)
    msg = v.read(0x1680c1e + unwrap[0x1680c17].disp, unwrap[0x1680c1e].operands[1].imm)
    print(msg)
    assert msg == b"called `Option::unwrap()` on a `None` value"
    for addr, n, dep, offset in [(0x1680c10, 25, "sysroot", 3129),
                                  (0x1680e60, 18, "sysroot", 3304),
                                  (0x635de30, 165, "jemalloc", 84307)]:
        assert v.fde(addr) == (addr, addr+n)
        name = "sysroot-call" if dep == "sysroot" else "jemalloc-source"
        file = Path(f"research/work-items/RE-002-node115-{name}-link/linked-code.bin")
        source = file.read_bytes()[offset:offset+n]
        target = v.read(addr, n)
        print(file, offset, hex(addr), n, sha(source), sha(target), target.hex())
        assert source == target
        assert bytes([source[0] ^ 1]) + source[1:] != target
    try:
        check_rows([(*rows[0][:2], rows[2][2], 0), *rows[1:]])
    except AssertionError:
        print("rejected wrong first landing pad and 3 single-bit helper changes")
    else:
        raise AssertionError("misrouted unwind accepted")


if __name__ == "__main__":
    verify()
