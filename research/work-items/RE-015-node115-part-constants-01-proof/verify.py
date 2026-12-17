"""Static #115 Chain depth differential. Run from the repository root."""
import hashlib
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-015-node115-chain-decode-emulation"))
import emulate as E

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY = 0x2f35c20
CHECKS = {0x3183f4f, 0x3183faf, 0x3184344}


def inspect(img):
    assert hashlib.sha256(img.blob).hexdigest() == DIGEST
    print("node #115", DIGEST, "capstone", capstone.__version__)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, end in [(0x332c430, 0x333208d), (ENTRY, 0x2f35e5c),
                       (0x4680060, 0x4680295), (0x3183e50, 0x3184539)]:
        assert img.exact_fde(start) == (start, end)
        data = img.blob[img.offset(start):img.offset(end - 1) + 1]
        print(f"FDE {start:#x}..{end:#x}", hashlib.sha256(data).hexdigest())
        rows = dict((a, (n, op, arg)) for a, n, op, arg in cs.disasm_lite(data, start))
        assert sum(row[0] for row in rows.values()) == end - start
        for a, (n, op, arg) in rows.items():
            if op.startswith("j") and arg.startswith("0x"):
                assert int(arg, 16) in rows
            if (a in (0x332d195, 0x332f373, 0x2f35cee, 0x2f35e2d, 0x4680077,
                      0x3183f8b, 0x3183feb, 0x31843bc, 0x31843d0, 0x31843d2)
                    or any(b <= a < b + 26 for b in CHECKS)):
                print(f"{a:x}", data[a-start:a-start+n].hex(), op, arg)
        for call, target in {0x332d195: ENTRY, 0x332f373: ENTRY, 0x2f35cee: 0x3183e50,
                             0x2f35e2d: 0x4680060, 0x4680077: 0x3183e50}.items():
            if start <= call < end:
                assert rows[call][1:] == ("call", hex(target))


def observe(img, data, depth):
    m = E.Run(img, E.REAL_B.union(E.SLOTS.values())).m
    mem = m.memory
    mem.reset()
    mem.put_bytes(E.INP, data)
    for off, size, value in [(16, 8, E.INP), (24, 8, len(data)), (32, 1, 1), (34, 2, depth)]:
        mem.write(E.DE + off, size, value)
    m.run(ENTRY, {E.X.RDI: E.RES, E.X.RSI: E.DE})
    used = len(data) - mem.read(E.DE + 24, 8)
    assert mem.read(E.DE + 16, 8) == E.INP + used
    tag = mem.read(E.RES, 1)
    assert (0x318435a in m.seen) == (tag == 8)
    return tag, used, mem.read(E.DE + 34, 2), next(iter(m.seen & CHECKS), 0)


def corpus():
    # Outer maps dispatch separately. Exercise every fix count as a key.
    for marker in [*range(0x80, 0xa0), *range(0xc7, 0xca), *range(0xd4, 0xd9), *range(0xdc, 0xe0)]:
        width = {0xc7: 1, 0xc8: 2, 0xc9: 4, 0xdc: 2, 0xdd: 4, 0xde: 2, 0xdf: 4}.get(marker, 0)
        for prefix in (b'', b'\x81'):
            if not prefix and (marker < 0x90 or marker >= 0xde):
                continue
            head = prefix + bytes([marker])
            for size in range(width):
                yield head + bytes(size)
            yield head + bytes(width) + b'\x03\xc0'
    for data in ('8103c0', 'de000103c0', 'df0000000103c0', '810390', '80', '82', 'de00', '03', 'a54c6f63616c'):
        yield bytes.fromhex(data)


def compare(actual, expected):
    if actual != expected:
        raise ValueError(f"target rows differ: {len(actual)} vs {len(expected)} bytes")


def main():
    img = E.X.load_image()
    inspect(img)
    lines = ["# input depth tag consumed remaining check_va"]
    for data in corpus():
        for depth in (1, 2, 65535):
            tag, used, left, check = observe(img, data, depth)
            lines.append(f"{data.hex()} {depth} {tag} {used} {left} {check:x}")
    output = "\n".join(lines) + "\n"
    path = HERE / "depth.txt"
    if sys.argv[1:] == ["--write"]:
        path.write_text(output)
    compare(output, path.read_text())
    print(len(lines)-1, "vectors matched")
    for data in (b'\x90', b'\x81\x80', b'\xc7\x01', b'\xc7'):
        print(data.hex(), [observe(img, data, d)[:3] for d in (1, 2)])
    # Damage a valid map key and check the changed exit and cursor.
    valid = observe(img, bytes.fromhex("8103c0"), 1)
    damaged = observe(img, bytes.fromhex("8190c0"), 1)
    assert valid == (9, 3, 1, 0) and damaged == (8, 2, 0, 0x3183faf)
    print("map key 03 -> 90", valid[:3], "->", damaged[:3])
    try:
        compare(output, path.read_text().replace(" 1 8 ", " 1 6 ", 1))
    except ValueError:
        print("corrupt tag 8 -> 6 rejected")
    else:
        raise AssertionError("corruption accepted")


if __name__ == "__main__":
    main()
