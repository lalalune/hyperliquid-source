"""RE-015 #115. Sixth Locus sequence element through both slice readers."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "locus-map-completion"))
from compare import caller, path, rip
from replay import image, body, position, codec


def block(ops, pc, end):
    while pc < end:
        op = ops[pc]
        print(hex(pc), op.bytes.hex(), op.mnemonic, op.op_str)
        pc += op.size
    assert pc == end


def message(ops, miss):
    data, table, length, call = path(ops, miss, "call")
    fmt = call.operands[0].imm
    helper = body(fmt)
    template = rip(helper[fmt+0x3c])
    raw = image.read(template, 31)
    print("format", hex(template), raw.hex())
    assert raw == b"\x0finvalid length \xc0\x0b, expected \xc0\0"
    adapter = rip(helper[fmt+0x30])
    thunk = body(adapter)
    slot = rip(table)+thunk[adapter+7].disp
    pointer = rip(data)
    number = rip(helper[fmt+0x1a])
    rel = image.relative_addends({slot, pointer, number})
    for target, (pos, value) in rel.items():
        print("relative", hex(target), hex(pos), hex(value))
    writer = rel[slot][1]
    assert writer == 0x5c4f180
    body(writer)
    size = image.read(pointer+8, 8)
    name = image.read(rel[pointer][1], int.from_bytes(size, "little"))
    print("expected", size.hex(), name.hex())
    return raw[1:16]+str(length.operands[1].imm).encode()+raw[18:29]+name


rows = bytearray()
count = 0
for start, gate, store, copy, reader, visitor, error in [
    (0x1f7e100, 0x1f806bb, 0x1f81f83, 0x1f7f20d, 0x2674e40, 0x2690d70, 0x2cf1360),
    (0x4112920, 0x4114ea3, 0x4116793, 0x4113a0a, 0x467f590, 0x46826b0, 0x45a8fe0),
]:
    ops = caller(start)
    helper = ops[gate].operands[0].imm
    sites = [pc for pc, i in ops.items() if i.mnemonic == "call" and i.operands[0].imm == helper]
    print("sequence access", list(map(hex, sites)))
    assert len(sites) == 6 and sites[-1] == gate
    block(ops, sites[0]-18, sites[0]+5)
    for index, site in enumerate(sites):
        success = path(ops, site, "jne")[-1].operands[0].imm
        missing = path(ops, success, "jne")[-1].operands[0].imm
        arg = path(ops, missing, "call")[-2]
        assert arg.op_str == "edi, edi" if not index else arg.operands[1].imm == index
    block(ops, gate-13, gate+32)
    pc = ops[gate+13].operands[0].imm
    block(ops, pc, pc+0x47)
    assert ops[pc+0x1b].operands[0].imm == reader
    assert ops[pc+0x28].operands[0].imm == gate+19
    assert ops[pc+0x2e].disp == ops[pc+0x20].disp+1
    assert ops[store].disp == ops[pc+0x36].disp
    block(ops, store, store+25)
    _, base, length, _ = path(ops, copy, "call")
    assert ops[store+5].disp-base.disp == 0xb9a and length.operands[1].imm == 0xba0
    msg = message(ops, ops[pc+8].operands[0].imm)
    print("short sequence", msg)
    scan = body(helper)
    assert scan[helper+0x8f].disp == 8 and scan[helper+0x8f].operands[1].imm == 0
    mask = scan[helper+0x25].operands[1].imm
    close = scan[helper+0x7d].operands[1].imm
    comma = scan[helper+0x99].operands[1].imm
    assert scan[helper+0xf3].operands[1].imm == close
    assert all(scan[helper+x].disp == 40 for x in (0x42, 0xa7, 0xcc))
    before, after, wrong, trailing = [scan[helper+x].operands[1].imm for x in (0x56,0xe0,0x109,0x117)]
    peek = scan[helper+0x67].operands[0].imm
    body(peek)
    prefix = b'[0,1,2,3,4'

    def emit(tail, budget=2, value=None):
        global count
        data = prefix+tail
        at = len(prefix)
        depth, line, col, expected = budget, 0, 0, b""
        for phase in range(2):
            while at < len(data) and mask >> data[at] & 1:
                at += 1
            if at == len(data):
                kind = after if phase else before
            elif data[at] == close:
                kind = trailing if phase else 200
                if not phase:
                    expected = msg
            elif phase:
                if data[at] == 123 and budget == 1:
                    kind, depth = 24, 0
                else:
                    step, kind = value
                    at += step
                    if kind < 50 or kind == 100:
                        line, col = position(data[:at])
                    break
            elif data[at] != comma:
                kind = wrong
            else:
                at += 1
                continue
            if kind != 200:
                line, col = position(data[:at+1])
            break
        rows.extend(struct.pack("<9H", len(data), len(prefix), budget, len(expected),
                                at, depth, kind, line, col)+data+expected)
        count += 1

    for space in [b"", b" \t", b"\r\n  "]:
        for sep in [b""]+[bytes([n]) for n in range(256)]:
            emit(space+sep)
        for suffix in [b"", b"]", b"]x"]:
            emit(space+b","+space+suffix)
        for name in [b"Local", b"Sandbox", b"Testnet", b"Mainnet", b"LOCAL"]:
            status, tag = codec.run_visitor(image, visitor, {error:codec.error_stub},
                                           "visitor_result", name)[0]
            quoted = b'"'+name+b'"'
            for token in [quoted, b'{'+quoted+b':null}']:
                outcome = (len(token),50+tag) if status == "ok" else (
                    len(quoted)+int(token.startswith(b"{")),0)
                for depth in [1,2,255,256]:
                    emit(space+b","+space+token+b",false]", depth, outcome)
        for token, code in [(b'{"Local":true',100),(b'{"Mainnet":nulX',9)]:
            emit(space+b","+space+token+b"}]", 2, (len(token),code))

probe = ["work/seq-chain"]
subprocess.run(probe, input=rows, check=True)
print("matched", count, hashlib.sha256(rows).hexdigest())
for index in [8,10,12,14,16,rows.index(msg)]:
    bad = rows.copy()
    bad[index] ^= 1
    r = subprocess.run(probe, input=bad, capture_output=True)
    assert r.returncode and b"assertion" in r.stderr
    print("rejected", index)
