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


def position(data):
    return data.count(b"\n")+1, len(data)-data.rfind(b"\n")-1


def table(base, outer):
    data = image.read(base, 20)
    targets = [base+x for x in struct.unpack("<5i", data)]
    assert all(x in outer for x in targets)
    print("table", hex(base), data.hex(), list(map(hex, targets)))
    return targets


def emit(data, offset, cursor, tag, code=0, peek=False):
    line, col = position(data[:cursor+peek]) if tag == 4 else (0, 0)
    vectors.extend(struct.pack("<7H", len(data), offset, cursor, tag, code, line, col)+data)
    counts[tag, code] += 1


def compare():
    probe = ["work/chain-key"]
    subprocess.run(probe, input=vectors, check=True)
    print("matched", sum(counts.values()), sorted(counts.items()), hashlib.sha256(vectors).hexdigest())
    for index in range(4, 14, 2):
        bad = vectors.copy()
        bad[index] ^= 1
        result = subprocess.run(probe, input=bad, capture_output=True)
        assert result.returncode and b"assertion" in result.stderr
        print("rejected flipped byte", index)


def quoted(entry, base, inner, visitor, helper, peek):
    outer = body(entry)
    reader = body(inner)
    assert outer[entry+0x7f].operands[0].imm == inner
    lea = outer[entry+0x88]
    assert lea.address+lea.size+lea.disp == base
    targets = table(base, outer)
    assert targets[4] == entry+0x114
    tags = [outer[x].operands[1].imm for x in targets[:4]]
    assert tags == list(range(4))
    mask = outer[entry+40].operands[1].imm
    quote = outer[entry+55].operands[1].imm
    brace = outer[entry+161].operands[1].imm
    empty, invalid = [outer[entry+x].operands[1].imm for x in (87, 577)]
    assert outer[entry+104].operands[0].imm == peek
    calls = [i for i in reader.values() if i.mnemonic == "call"]
    assert calls[1].address+calls[1].size+calls[1].disp == 0x64e08f8
    assert calls[2].operands[0].imm == visitor
    print(hex(entry), tags, mask, quote, brace, empty, invalid)
    assert (quote, brace, empty, invalid) == (34, 123, 5, 10)
    for prefix in (b"", b"x\n "):
        for ws in (b"", b" \r\t\n "):
            begin = prefix+ws
            off = len(prefix)
            emit(begin, off, len(begin), 4, empty, True)
            for byte in range(256):
                if byte in (quote, brace):
                    continue
                data = begin+bytes([byte])+b'"Local"'
                if byte <= quote and mask >> byte & 1:
                    emit(data, off, len(data), tags[0])
                else:
                    emit(data, off, len(begin), 4, invalid, True)
            for name in (b"Local", b"Sandbox", b"Testnet", b"Mainnet", b"local", b"", "é".encode()):
                status, tag = codec.run_visitor(image, visitor, {helper: codec.error_stub},
                                                "visitor_result", name)[0]
                for spelling in (name, b"".join(b"\\u%04x" % b for b in name) if name.isascii() else name):
                    token = begin+b'"'+spelling+b'"'
                    for suffix in range(256):
                        emit(token+bytes([suffix]), off, len(token), tags[tag] if status == "ok" else 4)


if __name__ == "__main__":
    vectors, counts = bytearray(), Counter()
    assert image.relative_addends([0x64e08f8])[0x64e08f8][1] == 0x5c56b60
    quoted(0x2674e40, 0x5f2970, 0x1e220f0, 0x2690d70, 0x2cf1360, 0x1d75420)
    quoted(0x467f590, 0x7d3f9c, 0x3fbaf10, 0x46826b0, 0x45a8fe0, 0x3ef1a90)
    compare()
