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


def render(template, *args):
    parts = []
    for arg in args:
        n = template[0]
        assert template[1+n] == 0xc0
        parts.extend((template[1:1+n], arg))
        template = template[2+n:]
    if template != b"\0":
        assert len(template) == template[0] + 2 and template[-1] == 0
        parts.append(template[1:-1])
    return b"".join(parts)


tables = [0x63f8748, 0x6437328, 0x64915a8]
slots = [t + 16*i for t in tables for i in range(4)]
rel = image.relative_addends(slots + [0x64dfee0, 0x64df720, 0x64df6f0])
for slot in sorted(rel):
    print("RELATIVE", hex(slot), "file", hex(rel[slot][0]), "addend", hex(rel[slot][1]))
assert [rel[x][1] for x in (0x64dfee0, 0x64df720, 0x64df6f0)] == [0x5c4f1a0, 0x167fa70, 0x1680500]
expected_refs = refs(decode(0x5c4f1a0))
assert {0x9451d5, 0x9451dc, 0x44617d, 0x5c4f120, 0x64df6f0} <= set(expected_refs)
for thunk in (0x5c4f120, 0x15ebba0, 0x24a7c50, 0x46dd7f0):
    assert refs(decode(thunk)) == [0x64df720]
outer = literal(0x4365be, 34)
quote = literal(0x44617d, 6)
prefix = literal(0x9451d5, 7)
sep = literal(0x9451dc, 2)
vectors = bytearray()
fmt_slot = 0x64df6e8
print("format RELATIVE", hex(fmt_slot), image.relative_addends([fmt_slot]))
for kind, va in codec.FUNCTIONS[3:6]:
    assert kind == "visitor_tagged"
    visitor = decode(va)
    table, = refs(visitor)
    helper, = [i.operands[0].imm for i in visitor if i.mnemonic == "call"]
    error = decode(helper)
    branch, = [i for i in error if i.mnemonic == "jne"]
    selected = [i for i in error if i.address >= branch.operands[0].imm]
    assert refs(selected)[1:] == [0x64dfee0, 0x4365be]
    sink, = [i.operands[0].imm for i in selected if i.mnemonic == "call"]
    ins = decode(sink)
    assert refs(ins)[0] == fmt_slot
    # Even formatting arguments take the fallthrough, then skip literal copying.
    assert [(i.mnemonic, i.op_str) for i in ins[5:11]] == [
        ("mov", "r14, rdx"), ("mov", "rbx, rdi"), ("test", "r14b, 1"),
        ("jne", hex(sink+37)), ("mov", "rdi, rsp"), ("mov", "rdx, r14")]
    assert ins[11].mnemonic == "call" and ins[12].mnemonic == "jmp"
    join = ins[12].operands[0].imm
    # Track the formatted allocation symbolically to its output fields.
    fields = {}
    for i in ins:
        if i.address < join:
            continue
        if i.mnemonic != "mov":
            break
        dest, src = i.operands
        if dest.type == capstone.CS_OP_REG:
            assert i.reg_name(dest.reg) == "rax" and i.reg_name(src.mem.base) == "rsp"
            word = src.mem.disp
        else:
            assert i.reg_name(dest.mem.base) == "rbx"
            if dest.size == 1:
                assert dest.mem.disp == 0 and src.type == capstone.CS_OP_IMM
                tag = src.imm
            else:
                assert dest.size == 8 and i.reg_name(src.reg) == "rax"
                fields[word] = dest.mem.disp
    offset = fields[0]
    assert fields == {k: offset+k for k in (0, 8, 16)}
    print("output", hex(va), tag, fields)
    names = []
    for addr in range(table, table+64, 16):
        names.append(literal(rel[addr][1], int.from_bytes(image.read(addr+8, 8), "little")))
    options = prefix + sep.join(render(quote, n) for n in names)
    counts = [0, 0]
    for text in codec.visitor_inputs() + [b"\0", "é\n`".encode(), b"x"*65536]:
        try:
            text.decode()
        except UnicodeDecodeError:
            continue
        (status, value), machine = codec.run_visitor(image, va, {helper: codec.error_stub}, kind, text)
        if status == "ok":
            disc, pos, payload = value & 255, 1, bytes([value >> 8])
            counts[0] += 1
        else:
            (_, _, args), = machine.calls
            assert args[3:5] == (table, 4)
            disc, pos, payload = tag, offset, render(outer, text, options)
            counts[1] += 1
        vectors.extend(struct.pack("<BBII", disc, pos, len(text), len(payload))+text+payload)
    print(hex(va), "success/error", counts)
    assert counts == [4, 3346]

probe = ["work/chain-tagged"]
subprocess.run(probe, input=vectors, check=True)
print("10050 results matched", hashlib.sha256(vectors).hexdigest())
for index in (0, 1, 10):
    bad = vectors.copy()
    bad[index] ^= 1
    result = subprocess.run(probe, input=bad, capture_output=True)
    assert result.returncode != 0 and b"assertion" in result.stderr
    print("rejected flipped vector byte", index)
