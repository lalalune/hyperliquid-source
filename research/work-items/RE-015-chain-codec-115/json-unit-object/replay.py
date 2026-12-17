"""RE-015 #115 object dispatch and static unit payload comparison."""
import hashlib
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "json-quoted-value"))
from replay import body, table, position, image, codec, capstone


# Scalar instruction walk derived from the sibling json-plain-key packet.
def unit(data, offset):
    reader, buf = 1000, 3000
    r = dict(rdi=reader, rsp=10000)
    mem = {reader+24: buf, reader+32: len(data), reader+40: offset}
    mem.update(enumerate(data, buf))
    pc = entry
    mask = (1 << 64)-1

    def key(o):
        if o.type == capstone.CS_OP_REG:
            name = ins.reg_name(o.reg)
            return {"esi": "rsi", "sil": "rsi", "eax": "rax", "r9d": "r9",
                    "r8d": "r8", "r8b": "r8", "ecx": "rcx", "cl": "rcx"}.get(name, name)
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
        if op in ("push", "pop", "sub") or (op == "add" and key(args[0]) == "rsp"):
            continue
        if op in ("mov", "movabs", "movzx", "lea"):
            dest = r if args[0].type == capstone.CS_OP_REG else mem
            dest[key(args[0])] = key(args[1]) if op == "lea" else get(args[1])
        elif op in ("neg", "inc", "add"):
            x = get(args[0])
            delta = get(args[1]) if op == "add" else 1
            r[key(args[0])] = (-x if op == "neg" else x+delta) & mask
        elif op == "xor":
            assert key(args[0]) == key(args[1])
            r[key(args[0])] = 0
        elif op in ("cmp", "bt"):
            x, y = map(get, args)
            zero = x == y
            carry = (x >> y) & 1 if op == "bt" else x < y
        elif op.startswith("j"):
            if {"jmp": True, "je": zero, "jne": not zero, "jae": not carry,
                    "ja": not carry and not zero}[op]:
                pc = get(args[0])
        elif op == "call":
            target = get(args[0])
            assert target in (peek, current) and r["rdi"] == reader
            return mem[reader+40], mem[r["rsi"]], target == peek
        elif op == "ret":
            assert r["rax"] == 0
            return mem[reader+40], 0, False
        else:
            raise AssertionError(op)
    raise AssertionError("path bound")


def record(cursor, tag, code=0, look=False):
    line, col = position(data[:cursor+look]) if tag == 4 else (0, 0)
    vectors.extend(struct.pack("<8H", len(data), offset, depth, cursor, tag, code, line, col)+data)
    counts[tag, code] += 1


def outcomes(start, base, key):
    code = body(start)
    assert code[start+0xda].operands[0].imm == key
    lea = code[start+0xeb]
    assert lea.address+lea.size+lea.disp == base
    targets = table(base, code)
    assert targets[4] == start+0x181
    tags = []
    for pc in targets[:4]:
        call = code[pc+3]
        assert call.mnemonic == "call" and call.operands[0].imm == entry
        branch = code[call.address+8]
        success = branch.operands[0].imm if branch.mnemonic == "je" else branch.address+branch.size
        for _ in range(4):
            i = code[success]
            if i.op_str.startswith("al,") or i.mnemonic == "xor":
                tags.append(0 if i.mnemonic == "xor" else i.operands[1].imm)
                break
            success += i.size
    assert tags == [0, 1, 2, 3]
    assert code[start+0xbc].mnemonic == "dec"
    assert code[start+0xc1].operands[0].imm == start+0x24e
    assert code[start+0x1f7].operands[0].imm == current
    return tags, [code[start+x].operands[1].imm for x in (40, 0x201, 0x1ec, 0x25b, 0x24e)]


vectors, counts = bytearray(), Counter()
tails = [b"", b" \t\n", b"n", b"nu", b"nul", b"null", b"null \n", b"null }!", b"null, \"X\":null}"]
for j in range(1, 5):
    for x in range(256):
        tails.append(b"null"[:j]+bytes([x])+b"ull}"[j:])
for start, base, key, entry, peek, current, visitor, helper in [
        (0x2674e40, 0x5f2984, 0x1ded990, 0x1e3e7c0, 0x1d75420, 0x1d77b20, 0x2690d70, 0x2cf1360),
        (0x467f590, 0x7d3fb0, 0x3f7be60, 0x3fd2750, 0x3ef1a90, 0x3ef3450, 0x46826b0, 0x45a8fe0)]:
    instructions, seen = body(entry), set()
    assert body(current)[current+22].operands[0].imm == 0x5c56920
    tags, (mask, close, eof, invalid, limit) = outcomes(start, base, key)
    print("dispatch", tags, mask, close, eof, invalid, limit)
    for prefix, ws in [(b"", b""), (b"x\n ", b"\r\t \n")]:
        offset = len(prefix)
        begin = prefix+ws
        for name in (b"Local", b"Sandbox", b"Testnet", b"Mainnet", b"local"):
            status, value = codec.run_visitor(image, visitor, {helper: codec.error_stub},
                                              "visitor_result", name)[0]
            token = begin+b"{"+ws+b'"'+name+b'"'
            head = token+ws+b":"
            for depth in (1, 2, 255, 256):
                for tail in (tails if depth in (2, 256) and status == "ok" else [b"null}"]):
                    data = head+ws+tail
                    if depth == 1:
                        record(len(begin), 4, limit, True)
                    elif status != "ok":
                        record(len(token), 4)
                    else:
                        at, error, look = unit(data, len(head))
                        if error:
                            record(at, 4, error, look)
                            continue
                        while at < len(data) and data[at] <= 32 and mask >> data[at] & 1:
                            at += 1
                        if at == len(data):
                            record(at, 4, eof)
                        elif data[at] == close:
                            record(at+1, tags[value])
                        else:
                            record(at, 4, invalid)
    print("unit unvisited", [hex(i) for i in instructions if i not in seen])

probe = ["work/chain-key"]
subprocess.run(probe, input=vectors, check=True)
print("matched", sum(counts.values()), sorted(counts.items()), hashlib.sha256(vectors).hexdigest())
for index in range(4, 16, 2):
    bad = vectors.copy()
    bad[index] ^= 3 if index == 4 else 1
    result = subprocess.run(probe, input=bad, capture_output=True)
    assert result.returncode and b"assertion" in result.stderr
    print("rejected flipped byte", index)
