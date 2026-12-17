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


rel = image.relative_addends([0x64e08f8, 0x64e0b08])
print("RELATIVE", rel)
assert [rel[k][1] for k in (0x64e08f8, 0x64e0b08)] == [0x5c56b60, 0x5c54800]
string = body(0x5c56b60)
scan = body(0x5c567c0)
fail = body(0x5c56600)
assert string[0x5c56bbf].operands[0].imm == 0x5c567c0
assert string[0x5c56d30].operands[0].imm == 0x5c56600
assert fail[0x5c56615].operands[0].imm == 0x5c56920
quote, escape, limit = [scan[x].operands[1].imm for x in (0x5c567e9, 0x5c567f2, 0x5c567fb)]
eof, control = [string[x].operands[1].imm for x in (0x5c56d06, 0x5c56d18)]
assert string[0x5c56d11].mnemonic == string[0x5c56ce7].mnemonic == "inc"


@lru_cache(None)
def classify(entry, helper, spelling):
    return codec.run_visitor(image, entry, {helper: codec.error_stub},
                             "visitor_result", spelling)[0]


def position(data):
    return data.count(b"\n")+1, len(data)-data.rfind(b"\n")-1


# Interpret the reader instructions as data. Stack frame saves/restores
# are irrelevant here. Memory cells represent the accessed scalar fields.
def walk(data, offset):
    reader, out, buf, err = 1000, 2000, 3000, 9000
    r = dict(rdi=out, rsi=reader, rsp=10000)
    mem = {reader+24: buf, reader+32: len(data), reader+40: offset}
    mem.update(enumerate(data, buf))
    code = line = col = 0
    pc = entry
    mask = (1 << 64)-1

    def key(o):
        if o.type == capstone.CS_OP_REG:
            name = ins.reg_name(o.reg)
            return {"esi": "rsi", "edi": "rdi", "ecx": "rcx", "cl": "rcx"}.get(name, name)
        m = o.mem
        return ((r[ins.reg_name(m.base)] if m.base else 0) +
                (r[ins.reg_name(m.index)]*m.scale if m.index else 0) + m.disp) & mask

    def get(o):
        if o.type == capstone.CS_OP_IMM:
            return o.imm
        return (r if o.type == capstone.CS_OP_REG else mem)[key(o)]

    for _ in range(4096):
        seen.add(pc)
        ins = instructions[pc]
        pc += ins.size
        op, args = ins.mnemonic, ins.operands
        if op in ("push", "pop", "sub", "add"):
            assert op in ("push", "pop") or key(args[0]) == "rsp"
            continue
        if op in ("mov", "movabs", "movzx", "lea"):
            dest = r if args[0].type == capstone.CS_OP_REG else mem
            dest[key(args[0])] = key(args[1]) if op == "lea" else get(args[1])
        elif op in ("neg", "inc"):
            x = get(args[0])
            r[key(args[0])] = (-x if op == "neg" else x+1) & mask
        elif op in ("cmp", "test", "bt"):
            x, y = map(get, args)
            zero = x == y if op == "cmp" else (x & y) == 0
            carry = (x >> y) & 1 if op == "bt" else x < y
        elif op.startswith("j"):
            if {"jmp": True, "je": zero, "jne": not zero, "jae": not carry,
                    "ja": not carry and not zero}[op]:
                pc = get(args[0])
        elif op == "call":
            target = pc + ins.disp if ins.disp else get(args[0])
            a, b = r["rdi"], r["rsi"]
            at = mem[reader+40]
            if target == 0x64e08f8:
                assert b == reader+24 and r["rdx"] == reader and mem[reader+16] == 0
                stop = next((j for j in range(at, len(data))
                             if data[j] < limit or data[j] in (quote, escape)), len(data))
                assert stop == len(data) or data[stop] != escape
                mem[reader+40] = min(stop+1, len(data))
                if stop < len(data) and data[stop] == quote:
                    mem[a], mem[a+8], mem[a+16] = 0, buf+at, stop-at
                else:
                    code = eof if stop == len(data) else control
                    line, col = position(data[:mem[reader+40]])
                    mem[a], mem[a+8] = 2, err
            elif target == visitor:
                spelling = data[b-buf:b-buf+r["rdx"]]
                status, value = classify(visitor, helper, spelling)
                mem[a] = int(status != "ok")
                if mem[a]:
                    mem[a+8] = err
                else:
                    mem[a+1] = value
            elif target == peek:
                assert a == reader
                code = mem[b]
                line, col = position(data[:at+1])
                r["rax"] = err
            elif target == fix:
                assert (a, b) == (err, reader)
                if not line:
                    line, col = position(data[:at])
                r["rax"] = err
            else:
                raise AssertionError(hex(target))
        elif op == "ret":
            assert r["rax"] == out
            assert mem[out+8] == (err if mem[out] == 4 else reader)
            return mem[reader+40], mem[out], code, line, col
        else:
            raise AssertionError(op)
    raise AssertionError("path bound")


cases = [b"", b" \t\r\n", b'"', b'"hello', b'"Local"', b'"Mainnet" \t',
         b'"Mainnet":', b'"Local":42', b'"":', b'"\xc3\xa9":', b'"MainNet":']
for byte in range(256):
    v = bytes([byte])
    cases.append(v+b'"Local":')
    for name in (b"Local", b"Sandbox", b"Testnet", b"Mainnet", b"local"):
        cases.append(b'"'+name+b'"'+v+b':1')
    if byte < 32:
        cases.append(b'"a'+v+b'b":')
for length in (7, 8, 15, 16, 31, 32, 63, 64, 127):
    cases.extend([b" "*length+b'"Local"'+b"\t"*length+b":",
                  b'"'+b"x"*length+b'"', b'"'+b"x"*length])
vectors = bytearray()
for entry, visitor, helper, peek, fix in [
        (0x1ded990, 0x2690d70, 0x2cf1360, 0x1d75420, 0x2cf8390),
        (0x3f7be60, 0x46826b0, 0x45a8fe0, 0x3ef1a90, 0x4671240)]:
    instructions = body(entry)
    peek_body = body(peek)
    assert peek_body[peek+17].mnemonic == "inc"
    assert peek_body[peek+31].mnemonic == "cmovae"
    assert peek_body[peek+38].operands[0].imm == 0x5c56920
    seen, counts = set(), Counter()
    for prefix in (b"", b"{\n", b" \r\n \t"):
        for case in cases:
            data = prefix+case
            result = walk(data, len(prefix))
            counts[result[1:3]] += 1
            vectors.extend(struct.pack("<7H", len(data), len(prefix), *result)+data)
    print(hex(entry), sum(counts.values()), sorted(counts.items()))
    print("unvisited", [hex(a) for a in instructions if a not in seen])
probe = ["work/chain-key"]
subprocess.run(probe, input=vectors, check=True)
print("matched", len(cases)*6, hashlib.sha256(vectors).hexdigest())
for index in (4, 6, 8, 10, 12):
    bad = vectors.copy()
    bad[index] ^= 1
    result = subprocess.run(probe, input=bad, capture_output=True)
    assert result.returncode and b"assertion" in result.stderr
    print("rejected flipped byte", index)
