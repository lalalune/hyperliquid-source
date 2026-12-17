"""RE-015 #115 unexpected type dispatch, RELATIVE edges and format strings."""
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


ctor = body(0x5c54bd0)
expect = body(ref(ctor[0x5c54c0c]))
assert expect[0x5c57957].disp == 24
build = body(ctor[0x5c54c24].operands[0].imm)
fmt = body(0x5c55110)
assert [fmt[x].operands[1].imm for x in (0x5c5511a, 0x5c5511f)] == [3, 7]
display = body(0x5c4f380)
base = ref(display[0x5c4f387])
targets = [base+x for x in struct.unpack("<12i", read(base, 48))]
print("format destinations", list(map(hex, targets)))
assert [targets[x] for x in (0, 5, 10, 11)] == [0x5c4f397, 0x5c4f590, 0x5c4f607, 0x5c4f40d]
boolean = body(0x16896b0)
wrapper = body(ref(display[0x5c4f5a3]))
debug = body(0x1689750)
quote = debug[0x1689779].operands[1].imm
assert quote == debug[0x1689aa3].operands[1].imm
edges = {
    ref(ctor[0x5c54bf8]): 0x5c55110,
    ref(build[0x5c54e68]): 0x5c53f00,
    ref(fmt[0x5c551c2]): 0x5c4f380,
    ref(display[0x5c4f3a9]): 0x16896b0,
    ref(wrapper[0x5c4f10d]): 0x1689750,
}
sites = []
for site in syntax.sites:
    code, kinds, mask = syntax.dispatch(*site)
    slot = ref(body(site[0])[site[0]+0xf8])+expect[0x5c57957].disp
    edges[ref(code[0x110])] = 0x5c56b60
    edges[ref(code[0x21a])] = 0x5c54bd0
    sites.append((code, kinds, slot))
rel = image.relative_addends(set(edges) | {s for _, _, s in sites})
for slot, (off, va) in rel.items():
    print("RELATIVE", hex(slot), hex(off), hex(va))
assert all(rel[k][1] == v for k, v in edges.items())


def cases(c, kinds):
    for lead in b"ft":
        suffix, word = syntax.literal(c, kinds[lead])
        assert word in (0, 256)
        text = fixed(boolean, 0x16896b8 if word else 0x16896cd)
        token = bytes([lead])+suffix
        assert text == token
        yield token, len(token), template(display[0x5c4f3bc], text), 0
    for lead in b"[{":
        tag = c[kinds[lead]+3].operands[1].imm
        yield bytes([lead]), 0, fixed(display, targets[tag]+11), tag
    assert c[0x135].operands[1].imm == 5
    prefix = template(display[0x5c4f5b6], b"")
    q = bytes([quote])
    for x in range(256):
        if ((x+debug[0x16897e6].disp) & 255) < debug[0x16897e9].operands[1].imm:
            continue
        if x in [debug[a].operands[1].imm for a in (0x16897ef, 0x16897f4)]:
            continue
        for encoded in (bytes([x]), b"\\u%04x" % x):
            token = q+encoded+q
            yield token, len(token), prefix+q+bytes([x])+q, 5
    for text in (b"", b"Local", b"x at line 4 column 5", b"a"*257):
        token = q+text+q
        yield token, len(token), prefix+token, 5


vectors, counts = bytearray(), Counter()
for code, kinds, slot in sites:
    entry = rel[slot][1]
    expected = fixed(body(entry), entry+11)
    assert expected == b"unit"
    pattern = template(ctor[0x5c54c18], b"{}", expected)
    for token, consumed, actual, tag in cases(code, kinds):
        message = pattern.replace(b"{}", actual)
        for name in (b"Local", b"Sandbox", b"Testnet", b"Mainnet", b"L\\u006fcal"):
            for prefix, ws in [(b"", b""), (b"xx\n", b"\r\n\t")]:
                head = prefix+b'{"'+name+b'":'+ws
                cursor = len(head)+consumed
                for tail in (b"", b"}", b"\n!", b","):
                    data = head+token+tail
                    line, column = syntax.position(data[:cursor])
                    vectors.extend(struct.pack("<7H", len(data), len(message), len(prefix),
                                               cursor, 0, line, column)+data+message)
                    counts[tag] += 1
probe = ["work/chain-key"]
subprocess.run(probe, input=vectors, check=True)
print("matched", sum(counts.values()), sorted(counts.items()), hashlib.sha256(vectors).hexdigest())
for index in (6, 8, 10, 12, -1):
    bad = vectors.copy()
    bad[index] ^= 1
    result = subprocess.run(probe, input=bad, capture_output=True)
    assert result.returncode and b"assertion" in result.stderr
    print("rejected", index)
