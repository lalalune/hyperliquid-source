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
corrupt = []
for kind, va in codec.FUNCTIONS[3:]:
    tagged = kind == "visitor_tagged"
    visitor = decode(va)
    table, = refs(visitor)
    assert table in tables
    helper, = [i.operands[0].imm for i in visitor if i.mnemonic == "call"]
    error = decode(helper)
    branch, = [i for i in error if i.mnemonic == "jne"]
    selected = [i for i in error if i.address >= branch.operands[0].imm]
    fmt, slot, template = refs(selected)
    assert fmt in (0x15ebba0, 0x24a7c50, 0x46dd7f0)
    assert (slot, template) == (0x64dfee0, 0x4365be)
    sink, = [i.operands[0].imm for i in selected if i.mnemonic == "call"]
    print("nonempty sink", hex(sink), hex(frames[sink]["end"]))
    names = []
    for i in range(4):
        addr = table + i*16
        size = int.from_bytes(image.read(addr+8, 8), "little")
        names.append(literal(rel[addr][1], size))
    quoted = [render(quote, n) for n in names]
    options = prefix + sep.join(quoted)
    success = messages = invalid = 0
    for text in codec.visitor_inputs() + [b"\0", "é\n`".encode()]:
        (status, value), machine = codec.run_visitor(image, va, {helper: codec.error_stub}, kind, text)
        out = bytearray([0xa5] * 16)
        if status == "ok":
            tag = value >> 8 if tagged else value
            assert names[tag] == text
            out[:2] = bytes([9 if tagged else 0, tag])
            expected = bytes([tag])
            success += 1
        else:
            (_, _, args), = machine.calls
            start = 3 if tagged else 2
            assert args[start:start+2] == (table, 4)
            if not tagged:
                out[0] = 1
                out[8:] = codec.ERR_SENTINEL.to_bytes(8, "little")
            try:
                text.decode()
            except UnicodeDecodeError:
                expected = b""
                invalid += 1
            else:
                expected = render(outer, text, options)
                messages += 1
                if text == b"":
                    print("empty input", repr(expected))
                    corrupt = [render(outer, text, prefix + sep.join(quoted[::-1])), expected.replace(b", ", b"; ")]
        assert bytes(machine.load(codec.OUT_BASE+i, 1) for i in range(16)) == out
        for field in (text, expected):
            vectors.extend(struct.pack("<I", len(field)) + field)
    print(hex(va), "success/diagnostic/raw rejection", success, messages, invalid)
    assert success == 4 and success + messages + invalid == 6677

probe = ["work/chain-visitor"]
subprocess.run(probe, input=vectors, check=True)
for bad in corrupt:
    result = subprocess.run(probe, input=struct.pack("<II", 0, len(bad)) + bad, capture_output=True)
    assert result.returncode != 0 and b"assertion" in result.stderr
    print("Rust rejected corrupted expected message", repr(bad))
print("33385 Rust results matched", hashlib.sha256(vectors).hexdigest())
