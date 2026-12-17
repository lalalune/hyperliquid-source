"""RE-015 #115 integer scanner and unit diagnostic comparison."""
import hashlib
import importlib.util
import struct
import subprocess
from collections import Counter
from pathlib import Path

path = Path(__file__).resolve().parents[1] / "json-payload-syntax/replay.py"
spec = importlib.util.spec_from_file_location("syntax", path)
syntax = importlib.util.module_from_spec(spec)
spec.loader.exec_module(syntax)
image, body = syntax.image, syntax.body


def ref(i):
    assert "rip" in i.op_str
    return i.address+i.size+i.disp


def read(at, size):
    data = image.read(at, size)
    print("data", hex(at), data.hex())
    return data


def fixed(code, va):
    return read(ref(code[va]), code[va+7].operands[1].imm)


def template(i, *args):
    pc = ref(i)
    out = bytearray()
    for arg in args:
        size = read(pc, 1)[0]
        out.extend(read(pc+1, size))
        assert read(pc+size+1, 1) == b"\xc0"
        out.extend(arg)
        pc += size+2
    n = read(pc, 1)[0]
    if n:
        out.extend(read(pc+1, n))
        assert read(pc+n+1, 1) == b"\0"
    return bytes(out)


def compare(binary, vectors, counts, indices):
    subprocess.run([binary], input=vectors, check=True)
    print(binary, "matched", sum(counts.values()), sorted(counts.items()),
          hashlib.sha256(vectors).hexdigest())
    for i in indices:
        bad = vectors.copy()
        bad[i] ^= 1
        result = subprocess.run([binary], input=bad, capture_output=True)
        assert result.returncode and b"assertion" in result.stderr
        print("rejected", i)


def heads():
    for name in (b"Local", b"Mainnet", b"Sandbox", b"Testnet", b"L\\u006fcal"):
        for prefix in (b"", b"xx\n"):
            yield len(prefix), prefix+b'{"'+name+b'": \t\n'


def scan(site):
    c, kinds, _ = syntax.dispatch(*site)
    assert kinds[45] == 0x240 and all(kinds[d] == 0x2ac for d in range(48, 58))
    assert c[0x25b].mnemonic == "xor" and c[0x2c0].operands[1].imm == 1
    start = c[0x25d].operands[0].imm
    assert start == c[0x2c5].operands[0].imm
    assert all(c[x].operands[1].imm == 3 for x in (0x262, 0x2ca))
    assert ref(c[0x29a]) == 0x64e1350
    n = {a-start: i for a, i in body(start).items()}
    assert n[0x5a].operands[0].imm == site[3]
    assert n[0x13c].operands[0].imm == site[4]
    f = n[0x11a].operands[0].imm
    finish = {a-f: i for a, i in body(f).items()}
    assert [finish[x].operands[1].imm for x in (35, 44, 49)] == list(b".Ee")
    assert finish[0x79].mnemonic == "neg" and finish[0x7c].mnemonic == "js"
    return n, finish


def check():
    display, ctor, bridge = body(0x5c4f380), body(0x5c54bd0), body(0x5c50d80)
    base = ref(display[0x5c4f387])
    offsets = struct.unpack("<12i", read(base, 48))
    assert [base+offsets[bridge[x].operands[1].imm] for x in
            (0x5c50d9a, 0x5c50dd2)] == [0x5c4f537, 0x5c4f49f]
    edges = {ref(display[0x5c4f54a]): 0x1689420, ref(display[0x5c4f4b2]): 0x1689590,
             0x64e1350: 0x5c50d80, ref(bridge[0x5c50da1]): 0x5c54bd0,
             0x6424418: 0x26a1760, 0x647f588: 0x38dbd40}
    assert ref(bridge[0x5c50dd9]) == ref(bridge[0x5c50da1])
    rel = image.relative_addends(set(edges))
    print("RELATIVE", rel)
    assert all(rel[k][1] == v for k, v in edges.items())
    unsigned, signed = body(0x1689420), body(0x1689590)
    pairs = read(ref(unsigned[0x1689431]), 200)
    assert ref(unsigned[0x1689431]) == ref(signed[0x16895ae])
    assert pairs == b"".join(b"%02d" % i for i in range(100))
    fmt = template(display[0x5c4f55d], b"{}")
    messages, errors = bytearray(), bytearray()
    good, bad = Counter(), Counter()
    for site, unit in zip(syntax.sites, [0x26a1760, 0x38dbd40]):
        n, finish = scan(site)
        limit = (n[0x72].operands[1].imm+1)*10+n[0xdf].operands[1].imm
        assert limit == 2**64-1
        maximum = (limit+1)//2
        pattern = template(ctor[0x5c54c18], fmt, fixed(body(unit), unit+11))
        numbers = set(range(-1024, 1025)) | {-maximum, -maximum+1, maximum, limit, limit-1}
        for power in range(1, 20):
            numbers.update(x for x in (10**power+j for j in (-1, 0, 1)) if x <= limit)
        for offset, head in heads():
            for x in sorted(numbers):
                token = b"%d" % x
                cursor = len(head)+len(token)
                line, col = syntax.position(head+token)
                msg = pattern.replace(b"{}", token)
                for tail in (b"", b"}", b"\n", b"x"):
                    data = head+token+tail
                    messages.extend(struct.pack("<7H", len(data), len(msg), offset,
                                                cursor, 0, line, col)+data+msg)
                    good[finish[0x168 if x < 0 else 0x65].operands[1].imm] += 1
            cases = [(b"-", 1, 0x128, False)]
            for x in range(256):
                if 48 <= x <= 57:
                    for zero in (b"0", b"-0"):
                        cases.append((zero+bytes([x]), len(zero), 0x46, True))
                else:
                    cases.append((b"-"+bytes([x])+b"}", 2, 0x16e, False))
            for token, used, pc, peek in cases:
                code = n[pc].operands[1].imm
                cursor = len(head)+used
                data = head+token
                line, col = syntax.position(data[:cursor+peek])
                errors.extend(struct.pack("<8H", len(data), offset, 2, cursor,
                                          4, code, line, col)+data)
                bad[code] += 1
    compare("work/chain-key", messages, good, (6, 8, 10, 12, -1))
    compare("work/chain-syntax", errors, bad, (6, 10, 12, 14))


if __name__ == "__main__":
    check()
