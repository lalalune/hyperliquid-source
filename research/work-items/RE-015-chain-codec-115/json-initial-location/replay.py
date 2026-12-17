"""RE-015 #115. Decode linked names and diagnostic templates for the Rust probe."""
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


def refs(insns):
    return [i.address + i.size + i.disp for i in insns
            if any(o.type == capstone.CS_OP_MEM and i.reg_name(o.mem.base) == "rip" for o in i.operands)]


def literal(va, size):
    value = image.read(va, size)
    print(hex(va), value.hex(), repr(value))
    return value


tables = [0x6437328, 0x64915a8]
slots = [0x64df6e8, 0x64e14f0, 0x64dfcb8, 0x64df588, 0x64df480]
rel = image.relative_addends(slots + [t+16*i for t in tables for i in range(4)])
for slot in sorted(rel):
    print("RELATIVE", hex(slot), hex(rel[slot][0]), hex(rel[slot][1]))
assert [rel[s][1] for s in slots] == [0x141e3a0, 0x5c53f00, 0x167ff90, 0x635a7a0, 0x6355830]
body = decode(rel[slots[1]][1])
at = {i.address: i for i in body}
assert refs([at[0x5c53f34]]) == [slots[2]]
marker = literal(refs([at[0x5c53f1c]])[0], at[0x5c53f28].operands[1].imm)
column = at[0x5c54248].operands[1].imm.to_bytes(8, "little")
print("markers", marker, column)
assert at[0x5c543aa].operands[0].imm == 0x5c5425c
assert [at[x].op_str for x in (0x5c5425c, 0x5c5425e)] == ["ebp, ebp", "r13d, r13d"]
fields = [i for i in body if 0x5c542ae <= i.address < 0x5c542cb]
assert [(i.operands[0].mem.disp-32, i.op_str.split(", ")[1]) for i in fields] == [
    (0, "0"), (8, "rax"), (16, "r12"), (24, "rbp"), (32, "r13")]
assert at[0x5c542cb].operands[1].imm == 40
code = fields[0].operands[1].imm


def suffix(message):
    # Decimal suffix eligibility only. Full integer parsing isn't needed
    # because a chain diagnostic always fails before that stage.
    start = message.rfind(marker)
    if start < 0:
        return None
    line, sep, col = message[start+len(marker):].partition(column)
    if sep and line.isdigit() and col.isdigit():
        return line, col
    return None


outer = literal(0x4365be, 34)
quote = literal(0x44617d, 6)
prefix = literal(0x9451d5, 7)
separator = literal(0x9451dc, 2)
assert outer[0] == 17 and outer[18:20] == b"\xc0\x0c" and outer[-2:] == b"\xc0\0"
assert quote[::2] == b"\x01\xc0\x60" and quote[3] == 1 and quote[5] == 0
cases = codec.visitor_inputs() + [b"\0", "é\n`".encode()]
for ending in (b"", b"1", b"18446744073709551616", b"1\n", b"-1", "２".encode()):
    for lead in (b"", b"x at line 9 column 1", b"\0\n"):
        cases.append(lead + marker + b"23" + column + ending)
vectors = bytearray()
for kind, va in codec.FUNCTIONS[6:]:
    assert kind == "visitor_result"
    visitor = decode(va)
    table, = refs(visitor)
    assert table in tables
    helper, = [i.operands[0].imm for i in visitor if i.mnemonic == "call"]
    error = decode(helper)
    branch, = [i for i in error if i.mnemonic == "jne"]
    selected = [i for i in error if i.address >= branch.operands[0].imm]
    assert refs(selected)[1:] == [0x64dfee0, 0x4365be]
    sink, = [i.operands[0].imm for i in selected if i.mnemonic == "call"]
    custom = decode(sink)
    assert refs([i for i in custom if i.mnemonic == "call"])[:4] == [
        slots[0], slots[4], 0x64df508, slots[1]]
    names = []
    for addr in range(table, table+64, 16):
        names.append(literal(rel[addr][1], int.from_bytes(image.read(addr+8, 8), "little")))
    options = prefix + separator.join(quote[1:2]+n+quote[4:5] for n in names)
    counts = [0, 0, 0]
    for text in cases:
        try:
            text.decode()
        except UnicodeDecodeError:
            continue
        (status, value), machine = codec.run_visitor(image, va, {helper: codec.error_stub}, kind, text)
        disc = machine.load(codec.OUT_BASE, 1)
        if status == "ok":
            pos, payload = 1, bytes([value])
            counts[0] += 1
        else:
            (_, _, args), = machine.calls
            assert args[2:4] == (table, 4)
            pos = 8
            assert machine.load(codec.OUT_BASE+pos, 8) == codec.ERR_SENTINEL
            payload = outer[1:18] + text + outer[20:32] + options
            assert suffix(payload) is None
            assert suffix(payload + b" at line 17 column 9") == (b"17", b"9")
            counts[1] += 1
            counts[2] += marker in payload
        vectors.extend(struct.pack("<BBIIQQQ", disc, pos, len(text), len(payload), code, 0, 0)+text+payload)
    print(hex(va), "success/error/with marker", counts)
    assert counts[:2] == [4, 3363]

probe = ["work/chain-json"]
subprocess.run(probe, input=vectors, check=True)
print("6734 results matched", hashlib.sha256(vectors).hexdigest())
for index in (0, 1, 10, 18, 26, 34):
    bad = vectors.copy()
    bad[index] ^= 1
    result = subprocess.run(probe, input=bad, capture_output=True)
    assert result.returncode != 0 and b"assertion" in result.stderr
    print("rejected flipped vector byte", index)
