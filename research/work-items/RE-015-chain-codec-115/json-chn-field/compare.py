"""RE-015 #115: decoded map field dispatch through the chain value call."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"json-quoted-value"))
from replay import body, frames, image, md, position, codec


def rip(op):
    return op.address+op.size+op.disp


def caller(site):
    start = max(a for a in frames if a <= site)
    end = frames[start]["end"]
    assert start <= site < end
    raw = image.read(start, end-start)
    print("caller FDE", hex(start), hex(end), hashlib.sha256(raw).hexdigest())
    ops = {op.address: op for op in md.disasm(raw, start)}
    assert sum(op.size for op in ops.values()) == len(raw)

    def block(a, n):
        result = {}
        pc = a
        while pc < a+n:
            op = ops[pc]
            print(hex(pc), op.bytes.hex(), op.mnemonic, op.op_str)
            result[pc-a] = op
            pc += op.size
        return result
    return block


vectors = bytearray()
count = 0
for loop, call, reader, peek, visitor, helper in [
    (0x1f7e2c0, 0x1f7ef67, 0x2674e40, 0x1d75420, 0x2690d70, 0x2cf1360),
    (0x4112ae0, 0x4113764, 0x467f590, 0x3ef1a90, 0x46826b0, 0x45a8fe0),
]:
    block = caller(call)
    mask = block(loop-0x165, 10)[0].operands[1].imm
    init = block(loop-0x3e, 5)[0]
    empty = init.operands[1].imm
    dispatch = block(loop+0x58, 0x57)
    assert rip(dispatch[0]) == 0x64e08f8
    v = dispatch[0x2c].operands[0].imm
    field = body(v)
    length = field[v+5].operands[1].imm
    key = struct.pack("<HB", field[v+0x8f].operands[1].imm, field[v+0x99].operands[1].imm)
    assert length == len(key) and field[v+0x9f].mnemonic == "je"
    hit = field[v+0x9f].operands[0].imm
    tag = field[hit].operands[1].imm
    assert field[hit+2].disp == 1 and field[hit+5].operands[1].imm == 0
    base = rip(dispatch[0x47])
    raw = image.read(base+4*tag, 4)
    arm = base+struct.unpack("<i", raw)[0]
    print("table", hex(base), tag, raw.hex(), hex(arm))
    scan = block(arm, 0x58)
    assert scan[0].disp == init.disp and scan[0].operands[1].imm == empty == 4
    dup = block(scan[5].operands[0].imm, 0x53)
    label = rip(dup[0])
    template = rip(dup[0x3a])
    fmt = image.read(template, 22)
    print("duplicate", hex(label), image.read(label, length).hex(), hex(template), fmt.hex())
    assert image.read(label, dup[15].operands[1].imm) == key
    assert fmt == b'\x11duplicate field `\xc0\x01`\0'
    eof = block(scan[0x16].operands[0].imm, 0x1c)
    bad = block(scan[0x2f].operands[0].imm, 0x21)
    assert eof[0x17].operands[0].imm == bad[0x17].operands[0].imm == peek
    colon = scan[0x2b].operands[1].imm
    gate = block(scan[0x39].operands[0].imm, 0x46)
    assert gate[0].operands[1].imm == colon and gate[4].operands[0].imm == bad[0].address
    assert scan[0x3f].disp == gate[0x13].disp == 40
    assert gate[0x22].address == call and gate[0x22].operands[0].imm == reader
    assert gate[0x27].operands[1].imm == 1 and gate[0x2f].mnemonic == "je"
    error = block(gate[0x2f].operands[0].imm, 18)
    assert error[0].disp == gate[0x27].disp+8
    assert gate[0x35].disp == gate[0x27].disp+1 and gate[0x3d].disp == init.disp
    assert gate[0x41].operands[0].imm == loop
    print("contract", mask, key, colon, empty)

    def emit(name, tail, prior=4, budget=2, value=None):
        global count
        head = b'"'+name+b'"'
        data = head+tail
        at = len(head)
        slot, after, line, col = prior, budget, 0, 0
        if name != key:
            kind = 200
        elif slot != empty:
            kind = 201
        else:
            while at < len(data) and data[at] <= colon and mask >> data[at] & 1:
                at += 1
            if at == len(data) or data[at] != colon:
                kind = (eof if at == len(data) else bad)[0].operands[1].imm
                line, col = position(data[:at+1])
            else:
                at += 1
                if at == len(data):
                    kind = 5
                    line, col = position(data)
                else:
                    # Enter the prior reader contracts after a newline.
                    at += 1
                    if data[at] == 123 and budget == 1:
                        after, kind = 0, 24
                        line, col = position(data[:at+1])
                    else:
                        step, kind = value
                        at += step
                        if 50 <= kind < 54:
                            slot = kind-50
                        else:
                            line, col = position(data[:at])
        vectors.extend(struct.pack("<10H", len(data), len(head), budget, prior,
                                   at, after, kind, line, col, slot)+data)
        count += 1

    for prior in range(5):
        for sep in [b'']+[bytes([b]) for b in range(256)]:
            emit(key, b' \n\t'+sep, prior)
        for name in [b'Chn', b'chnx', b'ch', b'ctx', b'cls', b'ust']:
            emit(name, b':\n"Mainnet"', prior)
        for name in [b'Local', b'Sandbox', b'Testnet', b'Mainnet', b'local']:
            status, tag = codec.run_visitor(image, visitor, {helper: codec.error_stub},
                                            "visitor_result", name)[0]
            quoted = b'"'+name+b'"'
            for token in [quoted, b'{'+quoted+b':null}']:
                expected = (len(token), 50+tag) if status == "ok" else (
                    len(quoted)+int(token.startswith(b'{')), 0)
                for budget in [1, 2, 255, 256]:
                    emit(key, b'\r :\n'+token+b',', prior, budget, expected)
        for payload, kind in [(b'true', 100), (b'123.5', 100), (b'nulX', 9)]:
            token = b'{"Local":'+payload
            emit(key, b':\n'+token+b'}', prior, 2, (len(token), kind))

probe = ['work/chain-field']
subprocess.run(probe, input=vectors, check=True)
print("matched", count, hashlib.sha256(vectors).hexdigest())
for index in range(8, 20, 2):
    bad = vectors.copy()
    bad[index] ^= 1
    r = subprocess.run(probe, input=bad, capture_output=True)
    assert r.returncode and b'assertion' in r.stderr
    print("rejected", index)
