"""RE-015 #115. Static chain-key reader path comparison."""
import hashlib
import struct
import subprocess
import sys

import capstone

sys.path.insert(0, "tools")
import re015_chain_codec_115 as codec

assert __debug__
raw = codec.TARGET.read_bytes()
assert hashlib.sha256(raw).hexdigest() == codec.SHA115
print("RE-015 #115", codec.SHA115, sys.version.split()[0], capstone.__version__, flush=True)
image = codec.Image(raw)
frames = {r["start"]: r for r in codec.fde_extents.fde_extents(raw)[1]}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def decode(va):
    frame = frames[va]
    code = image.read(va, frame["end"] - va)
    print("FDE", hex(frame["fde"]), hex(va), hex(frame["end"]), hashlib.sha256(code).hexdigest())
    insns = list(md.disasm(code, va))
    assert sum(i.size for i in insns) == len(code)
    for i in insns:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
    return insns


from collections import Counter
from functools import lru_cache


def body(entry):
    return {i.address: i for i in decode(entry)}


def imm(ins):
    return ins.operands[-1].imm


def rip(ins):
    return ins.address + ins.size + ins.disp


for entry, call, visit, visitor in [
        (0x1ded990, 0x1deda20, 0x1deda3f, 0x2690d70),
        (0x3f7be60, 0x3f7bef0, 0x3f7bf0f, 0x46826b0)]:
    reader = body(entry)
    assert rip(reader[call]) == 0x64e08f8 and imm(reader[visit]) == visitor
rel = image.relative_addends([0x64e08f8])
print("relative", rel)
string = body(rel[0x64e08f8][1])
assert imm(string[0x5c56ba2]) == imm(string[0x5c56cb9]) == 1
assert imm(string[0x5c56cd2]) == 2
esc = body(imm(string[0x5c56baa]))
for site in (0x5c560b5, 0x5c560ef):
    assert any(i.mnemonic == "call" and i.op_str == "0x5c56920"
               for i in decode(imm(esc[site])))
base = rip(esc[0x5c55f86])
low = -imm(esc[0x5c55f7a])
table = image.read(base, 4*(1+imm(esc[0x5c55f7d])))
print("table", hex(base), table.hex())
invalid = imm(esc[0x5c55f80])
unicode_entry = 0x5c560f6
dispatch = {}
for byte, (offset,) in enumerate(struct.iter_unpack("<i", table), low):
    dest = base+offset
    if dest == invalid:
        continue
    if dest == unicode_entry:
        unicode_byte = byte
        continue
    store = esc[imm(esc[dest+7])+4]
    assert store.op_str.startswith("byte ptr [rax + r14],")
    assert store.address+store.size == 0x5c56085 or imm(esc[store.address+store.size]) == 0x5c56085
    dispatch[byte] = imm(store)
    print("append", byte, hex(dest), hex(store.address), imm(store))
assert len(dispatch) == 8 and unicode_byte == 117
bad, short = imm(esc[invalid]), imm(esc[0x5c56099])
quote, slash = imm(string[0x5c56c57]), imm(string[0x5c56be3])


def oracle(data, start, unicode=None):
    # Fixtures begin at the opening quote and supply a colon on success.
    pos = start+1
    buf = bytearray()
    while True:
        if pos == len(data):
            code = imm(string[0x5c56d06])
            break
        b = data[pos]
        pos += 1
        if b == quote:
            status, value = classify(bytes(buf))
            if status == "ok":
                assert data[pos] == 58
                return (pos+1, value, 0, 0, 0), b""
            code = 0
            break
        if b < 32:
            code = imm(string[0x5c56d18])
            break
        if b != slash:
            buf.append(b)
            continue
        if pos == len(data):
            code = short
            break
        selector = data[pos]
        pos += 1
        if selector == unicode_byte:
            pos, code = unicode(data, pos, buf)
            if code:
                break
        elif selector in dispatch:
            buf.append(dispatch[selector])
        else:
            code = bad
            break
    prefix = data[:pos]
    return (pos, 4, code, prefix.count(10)+1, pos-prefix.rfind(b'\n')-1), buf if not code else b""


@lru_cache(1024)
def classify(buf):
    return codec.run_visitor(image, 0x2690d70, {0x2cf1360: codec.error_stub},
                             "visitor_result", buf)[0]


def check(cases, unicode=None):
    vectors = bytearray()
    counts = Counter()
    for prefix in (b"", b"{\n  "):
        for key in cases:
            data = prefix+key
            fields, payload = oracle(data, len(prefix), unicode)
            vectors.extend(struct.pack("<8H", len(data), len(payload), len(prefix), *fields))
            vectors.extend(data+payload)
            counts[fields[1:3]] += 1
    print("cases", sorted(counts.items()), flush=True)
    probe = ["work/chain-key"]
    subprocess.run(probe, input=vectors, check=True)
    print("matched", sum(counts.values()), hashlib.sha256(vectors).hexdigest())
    assert vectors[2] > 0
    for index in (6, 8, 10, 12, 14, 16+vectors[0]):
        altered = vectors[:16+vectors[0]+vectors[2]]
        altered[index] ^= 1
        result = subprocess.run(probe, input=altered, capture_output=True)
        assert result.returncode and b"assertion" in result.stderr
        print("rejected flipped byte", index)


if __name__ == "__main__":
    lead = bytes([quote, slash])
    cases = [lead+b'n":', lead, b'"Local":']
    for selector in range(256):
        if selector != unicode_byte:
            cases.append(lead+bytes([selector])+b'":')
    for a in dispatch:
        for b in dispatch:
            for n in (0, 1, 16, 65):
                cases.append(b'"'+b'x'*n+bytes([slash,a])+b'y'*n+bytes([slash,b])+b'z'*n+b'":')
        for tail in (b"", b"\n", bytes([slash]), bytes([slash, 0])):
            cases.append(lead+bytes([a])+tail)
    check(cases)
