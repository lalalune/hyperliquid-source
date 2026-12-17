"""RE-015 #115 non-null token dispatch through syntax and position helpers."""
import hashlib
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "json-quoted-value"))
from replay import body, table, position, image, codec, capstone

sites = [
    (0x1e3e7c0, 0x1d76fd0, 0x2cf8390, 0x1d75420, 0x1d77b20),
    (0x3fd2750, 0x3ef2ab0, 0x4671240, 0x3ef1a90, 0x3ef3450),
]


def dispatch(unit, start, fix, peek, current):
    u, f = body(unit), body(fix)
    c = {pc-start: i for pc, i in body(start).items()}
    assert u[unit+0x6d].operands[1].imm == ord("n")
    assert u[unit+0x71].operands[0].imm == unit+0xf8
    assert u[unit+0x107].operands[0].imm == start
    assert u[unit+0x112].operands[0].imm == fix
    assert c[0x2f1].operands[0].imm == fix
    assert f[fix+7].op_str == "qword ptr [rdi + 0x18], 0"
    assert f[fix+12].operands[0].imm == fix+47
    assert f[fix+20].operands[0].imm == current
    assert c[0x230].operands[0].imm == current
    assert c[0x2e6].operands[0].imm == peek
    lo = -c[42].disp
    n = c[46].operands[1].imm+1
    base = start+62+c[55].disp
    raw = image.read(base, 4*n)
    jump = [base+x-start for x in struct.unpack(f"<{n}i", raw)]
    print("dispatch", hex(base), raw.hex(), list(map(hex, jump)))
    assert all(x in c for x in jump)
    kinds = {}
    for x in range(256):
        if lo <= x < lo+n:
            pc = jump[x-lo]
        elif x == c[0xe0].operands[1].imm:
            pc = 0xea
        elif x == c[0x23a].operands[1].imm:
            pc = 0x240
        else:
            pc = 0x2a2
        if pc == 0x2a2 and (x+c[0x2a2].operands[1].imm) % 256 < c[0x2a6].operands[1].imm:
            pc = 0x2ac
        elif pc == 0x2a2:
            pc = c[0x2aa].operands[0].imm-start
        kinds[x] = pc
    assert {x for x in kinds if kinds[x] != 0x2d8} == set(b'ftn"[{-0123456789')
    return c, kinds, u[unit+32].operands[1].imm


def literal(c, pc):
    tail = bytearray()
    while True:
        i = c[pc]
        if i.mnemonic == "jae":
            assert i.operands[0].imm == i.address-pc+0x225
        if i.mnemonic == "jne":
            assert i.operands[0].imm == i.address-pc+0x273
        if i.mnemonic == "cmp" and i.operands[1].type == capstone.CS_OP_IMM:
            assert c[pc+i.size].mnemonic == "jne"
            tail.append(i.operands[1].imm)
        if i.op_str.startswith("word ptr [rsp],"):
            return bytes(tail), i.operands[1].imm
        pc += i.size


def check():
    vectors, counts = bytearray(), Counter()
    for site in sites:
        c, kinds, mask = dispatch(*site)
        for lead, pc in kinds.items():
            cases = []
            if pc == 0x2d8 and not (mask >> lead & 1):
                cases.append((bytes([lead])+b"}", 0, pc, True))
            elif lead in b"ft":
                tail, word = literal(c, pc)
                print("boolean", lead, tail, word)
                for j, expected in enumerate(tail):
                    prefix = bytes([lead])+tail[:j]
                    cases.append((prefix, j+1, 0x225, False))
                    for b in range(256):
                        if b != expected:
                            cases.append((prefix+bytes([b])+b"}", j+2, 0x273, False))
            for token, consumed, source, peek in cases:
                code = c[source].operands[1].imm
                for prefix in (b"", b"xx\n"):
                    for name in (b"Local", b"Mainnet", b"Sandbox", b"Testnet"):
                        head = prefix+b'{"'+name+b'": \t\n'
                        data = head+token
                        cursor = len(head)+consumed
                        line, col = position(data[:cursor+peek])
                        vectors.extend(struct.pack("<8H", len(data), len(prefix), 2,
                                                   cursor, 4, code, line, col)+data)
                        counts[code] += 1
    probe = ["work/chain-key"]
    subprocess.run(probe, input=vectors, check=True)
    print("matched", sum(counts.values()), sorted(counts.items()), hashlib.sha256(vectors).hexdigest())
    for i in (6, 10, 12, 14):
        bad = vectors.copy()
        bad[i] ^= 1
        res = subprocess.run(probe, input=bad, capture_output=True)
        assert res.returncode and b"assertion" in res.stderr
        print("rejected", i)


if __name__ == "__main__":
    check()
